"""Scan a whole codebase — a directory tree or a set of in-memory files."""
from __future__ import annotations

import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable, Optional

from ..features.parser import LANG_BY_EXT, get_parser_singleton, SUPPORTED_LANGUAGES
from ..ml.registry import get_detector

# Directories never worth scanning.
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist",
              "build", "vendor", "third_party", ".idea", ".vscode", "target"}
_MAX_FILE_BYTES = 400_000


@dataclass
class ScanFinding:
    file: str
    func_name: str
    start_line: int
    end_line: int
    language: str
    is_vulnerable: bool
    score: float
    cwe: Optional[str]
    signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    findings: list[ScanFinding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    functions_scanned: int = 0
    languages: dict = field(default_factory=dict)
    target: str = ""

    @property
    def vulnerable_count(self) -> int:
        return sum(1 for f in self.findings if f.is_vulnerable)

    def summary(self) -> dict:
        by_cwe, by_lang = {}, {}
        for f in self.findings:
            if not f.is_vulnerable:
                continue
            by_cwe[f.cwe or "unknown"] = by_cwe.get(f.cwe or "unknown", 0) + 1
            by_lang[f.language] = by_lang.get(f.language, 0) + 1
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "functions_scanned": self.functions_scanned,
            "vulnerable_findings": self.vulnerable_count,
            "by_cwe": dict(sorted(by_cwe.items(), key=lambda x: -x[1])),
            "by_language": by_lang,
            "languages_seen": self.languages,
        }

    def to_dict(self) -> dict:
        return {
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings if f.is_vulnerable],
        }


def _scan_source(path: str, code: str, language: str, detector,
                 result: ScanResult, only_vulnerable: bool) -> None:
    parser = get_parser_singleton()
    funcs = parser.extract_functions(code, language)
    if not funcs:
        # score the whole file as one unit if no functions were parsed
        r = detector.predict(code, language)
        result.functions_scanned += 1
        if r.is_vulnerable or not only_vulnerable:
            result.findings.append(ScanFinding(
                path, "<file>", 1, code.count("\n") + 1, language,
                r.is_vulnerable, r.score, r.predicted_cwe, r.signals))
        return
    for fn in funcs:
        r = detector.predict(fn.code, language)
        result.functions_scanned += 1
        if r.is_vulnerable or not only_vulnerable:
            result.findings.append(ScanFinding(
                path, fn.name, fn.start_line, fn.end_line, language,
                r.is_vulnerable, r.score, r.predicted_cwe, r.signals))


def scan_files(files: Iterable[tuple[str, str]], *, only_vulnerable: bool = True,
               target: str = "files") -> ScanResult:
    """Scan an iterable of (path, source_code) pairs."""
    detector = get_detector()
    result = ScanResult(target=target)
    for path, code in files:
        lang = LANG_BY_EXT.get(Path(path).suffix.lower())
        if lang not in SUPPORTED_LANGUAGES or not code:
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        result.languages[lang] = result.languages.get(lang, 0) + 1
        try:
            _scan_source(path, code, lang, detector, result, only_vulnerable)
        except Exception:
            pass
    return result


def scan_directory(root: str, *, max_files: int = 2000,
                   only_vulnerable: bool = True) -> ScanResult:
    """Recursively scan a directory of source files."""
    root_path = Path(root)
    if not root_path.exists():
        raise FileNotFoundError(root)

    def _iter():
        count = 0
        for dirpath, dirnames, filenames in os.walk(root_path):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for name in filenames:
                if Path(name).suffix.lower() not in LANG_BY_EXT:
                    continue
                fp = Path(dirpath) / name
                try:
                    if fp.stat().st_size > _MAX_FILE_BYTES:
                        continue
                    code = fp.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                yield str(fp.relative_to(root_path)), code
                count += 1
                if count >= max_files:
                    return

    return scan_files(_iter(), only_vulnerable=only_vulnerable, target=str(root))
