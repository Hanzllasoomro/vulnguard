"""Detector interface + scikit-learn implementation.

`Detector` is the single seam the rest of the system depends on. Phase 2 can
add a `GNNDetector` implementing the same contract and register it — the API,
dashboard, IDE extension, and desktop app need no changes.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field, asdict
from typing import Optional

import joblib

from ..config import settings
from ..features.metrics import structural_metrics, find_dangerous_apis


@dataclass
class DetectionResult:
    is_vulnerable: bool
    score: float                       # P(vulnerable), 0..1
    language: str
    predicted_cwe: Optional[str] = None
    cwe_confidence: Optional[float] = None
    detector: str = "unknown"
    metrics: dict = field(default_factory=dict)
    signals: list[str] = field(default_factory=list)   # human-readable evidence

    def to_dict(self) -> dict:
        return asdict(self)


def resolve_verdict(ml_score: float, code: str, language: str,
                    threshold: float, ml_threshold: float) -> dict:
    """Shared hybrid decision used by every detector.

    1. a high-precision CWE rule fires    → vulnerable (rule wins)
    2. else a known-secure idiom present  → safe (ML false-positive suppressed)
    3. else                               → ML alone, needs clear confidence
    """
    from .cwe_rules import classify_cwe_rules, safe_idioms
    hint = classify_cwe_rules(code, language)
    if hint is not None:
        return {"is_vuln": True, "score": max(ml_score, hint.confidence),
                "cwe": hint.cwe, "cwe_conf": hint.confidence, "cwe_source": "rule",
                "rationale": hint.rationale, "safe": []}
    safe = safe_idioms(code, language)
    if safe:
        return {"is_vuln": False, "score": min(ml_score, 0.3), "cwe": None,
                "cwe_conf": None, "cwe_source": None, "rationale": None, "safe": safe}
    return {"is_vuln": ml_score >= ml_threshold, "score": ml_score, "cwe": None,
            "cwe_conf": None, "cwe_source": None, "rationale": None, "safe": []}


class Detector(abc.ABC):
    name: str = "base"

    @abc.abstractmethod
    def predict(self, code: str, language: str) -> DetectionResult:
        ...

    def predict_batch(self, items: list[tuple[str, str]]) -> list[DetectionResult]:
        return [self.predict(code, lang) for code, lang in items]


def _collect_signals(code: str, language: str, metrics: dict) -> list[str]:
    signals: list[str] = []
    hits = sorted(find_dangerous_apis(code, language))
    if hits:
        signals.append(f"Dangerous API usage: {', '.join(hits)}")
    if metrics.get("has_alloc") and not metrics.get("has_free"):
        signals.append("Allocation without matching free (possible leak / UAF)")
    if metrics.get("cyclomatic", 0) >= 10:
        signals.append(f"High cyclomatic complexity ({int(metrics['cyclomatic'])})")
    if metrics.get("num_pointers", 0) >= 8:
        signals.append("Heavy pointer arithmetic")
    return signals


class SklearnDetector(Detector):
    """TF-IDF + structural-metrics model (binary vuln + CWE multiclass)."""

    name = "tfidf_lr"

    def __init__(self, bundle: dict):
        self._vuln = bundle["vuln"]
        self._cwe = bundle.get("cwe")
        self.threshold = float(bundle.get("threshold", 0.5))
        # When NO high-precision rule fires, the ML model is on its own and is
        # noisy near 0.5, so it must be clearly confident to flag on its own.
        # This suppresses false positives on ordinary pointer/free/malloc code.
        self.ml_threshold = float(bundle.get("ml_threshold", 0.72))
        self.metadata = bundle.get("metadata", {})
        self.name = bundle.get("name", self.name)

    def predict(self, code: str, language: str) -> DetectionResult:
        language = (language or "unknown").lower()
        rec = [{"code": code, "language": language}]
        try:
            ml_score = float(self._vuln.predict_proba(rec)[0][1])
        except Exception:
            ml_score = float(self._vuln.predict(rec)[0])

        # Shared hybrid decision (rules + safe-idiom override + ML threshold).
        v = resolve_verdict(ml_score, code, language, self.threshold, self.ml_threshold)
        score, is_vuln = v["score"], v["is_vuln"]
        safe_signals_found = v["safe"]
        predicted_cwe, cwe_conf = v["cwe"], v["cwe_conf"]
        cwe_source, rule_rationale = v["cwe_source"], v["rationale"]
        # If a rule didn't name the CWE but the code is vulnerable, use the ML
        # CWE head as a fallback.
        if is_vuln and predicted_cwe is None and self._cwe is not None:
            try:
                probs = self._cwe.predict_proba(rec)[0]
                classes = self._cwe.classes_
                idx = int(probs.argmax())
                predicted_cwe = str(classes[idx])
                cwe_conf = float(probs[idx])
                cwe_source = "ml"
            except Exception:
                pass

        metrics = structural_metrics(code, language)
        signals = _collect_signals(code, language, metrics)
        if rule_rationale:
            signals.insert(0, f"{predicted_cwe}: {rule_rationale}")
        if not is_vuln and safe_signals_found:
            signals.insert(0, "Secure pattern detected: " + ", ".join(safe_signals_found))
        result = DetectionResult(
            is_vulnerable=is_vuln,
            score=round(score, 4),
            language=language,
            predicted_cwe=predicted_cwe,
            cwe_confidence=round(cwe_conf, 4) if cwe_conf is not None else None,
            detector=self.name,
            metrics=metrics,
            signals=signals,
        )
        result.metrics["cwe_source"] = cwe_source
        result.metrics["ml_score"] = round(ml_score, 4)
        return result


def load_detector(path: Optional[str] = None) -> SklearnDetector:
    """Load the trained model bundle from disk."""
    path = path or settings.model_path
    bundle = joblib.load(path)
    return SklearnDetector(bundle)
