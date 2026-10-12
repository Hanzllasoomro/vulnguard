"""Application service layer — orchestrates detect → match → remediate.

Kept separate from the HTTP layer so the same logic backs the API, the CLI,
and (later) the desktop app.
"""
from __future__ import annotations

from typing import Optional

from ..db import get_session
from ..db.models import Detection
from ..features.parser import get_parser_singleton, SUPPORTED_LANGUAGES
from ..features.langdetect import detect_language_from_content
from ..ml.registry import get_detector
from ..matching import get_matcher
from ..remediation import suggest_remediation

_AUTO_KEYS = {"", "auto", "detect", "none", None}


def analyze(code: str, language: Optional[str], *, detector: Optional[str] = None,
            with_match: bool = True, with_remediation: bool = True,
            persist: bool = True) -> dict:
    # Auto-detect the language from the code when not explicitly given.
    lang_key = (language or "").lower().strip()
    auto_detected = False
    language_confidence = None
    if lang_key in _AUTO_KEYS or lang_key not in SUPPORTED_LANGUAGES:
        guess = detect_language_from_content(code)
        language = guess.language or "python"
        language_confidence = guess.confidence
        auto_detected = True
    else:
        language = lang_key
    det = get_detector(detector)
    result = det.predict(code, language)

    # Per-function breakdown (whole-file submissions).
    functions = []
    if language in SUPPORTED_LANGUAGES:
        parser = get_parser_singleton()
        funcs = parser.extract_functions(code, language)
        if len(funcs) > 1:
            for f in funcs:
                fr = det.predict(f.code, language)
                functions.append({
                    "func_name": f.name, "start_line": f.start_line,
                    "end_line": f.end_line, "is_vulnerable": fr.is_vulnerable,
                    "score": fr.score, "predicted_cwe": fr.predicted_cwe,
                    "cwe_confidence": fr.cwe_confidence, "signals": fr.signals,
                })

    match_info = None
    if with_match:
        matches = get_matcher().query(code, language, top_k=1)
        if matches:
            m = matches[0]
            match_info = {
                "cve_id": m.cve_id, "cwe_id": m.cwe_id, "similarity": m.similarity,
                "func_name": m.func_name, "source": m.source, "snippet": m.snippet,
            }

    remediation = None
    if with_remediation and result.is_vulnerable:
        best = get_matcher().query(code, language, top_k=1)
        remediation = suggest_remediation(
            code, language, predicted_cwe=result.predicted_cwe,
            match=best[0] if best else None,
        )

    payload = {
        "language": language,
        "language_auto_detected": auto_detected,
        "language_confidence": language_confidence,
        "is_vulnerable": result.is_vulnerable,
        "score": result.score,
        "predicted_cwe": result.predicted_cwe,
        "cwe_confidence": result.cwe_confidence,
        "detector": result.detector,
        "signals": result.signals,
        "metrics": result.metrics,
        "functions": functions,
        "match": match_info,
        "remediation": remediation,
    }

    if persist:
        try:
            with get_session() as s:
                s.add(Detection(
                    language=language, code=code[:20000],
                    is_vulnerable=result.is_vulnerable, score=result.score,
                    predicted_cwe=result.predicted_cwe,
                    matched_cve=match_info["cve_id"] if match_info else None,
                    match_similarity=match_info["similarity"] if match_info else None,
                    detector=result.detector, result=payload,
                ))
        except Exception:
            pass
    return payload


def find_matches(code: str, language: str, top_k: int = 5) -> list[dict]:
    matches = get_matcher().query(code, (language or "").lower(), top_k=top_k)
    return [
        {"cve_id": m.cve_id, "cwe_id": m.cwe_id, "similarity": m.similarity,
         "func_name": m.func_name, "source": m.source, "snippet": m.snippet}
        for m in matches
    ]
