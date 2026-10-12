"""Content-based programming-language detection (C / C++ / Java / Python).

Unlike :func:`detect_language` (which needs a filename/extension), this guesses
the language from the *code itself*, so the scanner can auto-detect it.

Strategy — a hybrid, mirroring the detector's own ML+rules design:
  1. Weighted keyword/pattern **heuristics** per language (capped per signature
     so one repeated token can't dominate).
  2. **tree-sitter** parse-error ratios refine the scores — code that parses
     cleanly under a grammar is more likely to be that language. This cleanly
     separates Python (indent-based) from the brace languages and validates
     Java, while the heuristics settle the harder C-vs-C++ call.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .parser import get_parser_singleton, SUPPORTED_LANGUAGES

# (compiled pattern, weight). C++-specific markers are kept out of the C list
# and vice-versa so shared C/C++ syntax doesn't blur the two.
_SIGNATURES: dict[str, list[tuple[re.Pattern, float]]] = {
    "python": [
        (re.compile(r"^\s*def\s+\w+\s*\(", re.M), 3.0),
        (re.compile(r"^\s*(?:from\s+[\w.]+\s+)?import\s+\w", re.M), 2.5),
        (re.compile(r"^\s*class\s+\w+.*:\s*$", re.M), 2.0),
        (re.compile(r"\belif\b"), 3.0),
        (re.compile(r"\bself\b"), 1.5),
        (re.compile(r"\bprint\s*\("), 1.0),
        (re.compile(r"\b(None|True|False)\b"), 1.0),
        (re.compile(r"__\w+__"), 2.0),
        (re.compile(r":\s*$", re.M), 0.7),
        (re.compile(r"#(?!include)"), 0.4),
        (re.compile(r"\b(def|lambda|yield|async|await)\b"), 1.0),
    ],
    "java": [
        (re.compile(r"\bpublic\s+class\b"), 4.0),
        (re.compile(r"\b(public|private|protected)\s+static\s+void\s+main"), 4.0),
        (re.compile(r"\bSystem\.(out|err)\."), 3.5),
        (re.compile(r"^\s*import\s+java[\w.]*;", re.M), 4.0),
        (re.compile(r"^\s*package\s+[\w.]+;", re.M), 3.0),
        (re.compile(r"@Override|@Deprecated|@SuppressWarnings"), 2.5),
        (re.compile(r"\b(String|Integer|Boolean|ArrayList|HashMap)\b"), 1.5),
        (re.compile(r"\b(public|private|protected)\s+[\w<>\[\]]+\s+\w+\s*\("), 2.0),
        (re.compile(r"\b(extends|implements)\b"), 2.0),
        (re.compile(r"\bnew\s+\w+\s*\("), 1.0),
    ],
    "c": [
        (re.compile(r"#include\s*<\w+\.h>"), 3.0),
        (re.compile(r"\bprintf\s*\("), 1.5),
        (re.compile(r"\b(scanf|fgets|malloc|calloc|memcpy|strcpy)\s*\("), 2.0),
        (re.compile(r"\bstruct\s+\w+"), 1.0),
        (re.compile(r"\bint\s+main\s*\("), 2.0),
        (re.compile(r"\bNULL\b"), 1.0),
        (re.compile(r"\btypedef\b"), 1.5),
        (re.compile(r"\bchar\s*\*"), 1.0),
        (re.compile(r"->"), 0.6),
    ],
    "cpp": [
        (re.compile(r"#include\s*<(iostream|vector|string|map|memory|algorithm)>"), 4.0),
        (re.compile(r"\bstd::"), 4.0),
        (re.compile(r"\b(cout|cin|endl|cerr)\b"), 3.5),
        (re.compile(r"\busing\s+namespace\s+std"), 4.0),
        (re.compile(r"\btemplate\s*<"), 3.0),
        (re.compile(r"\bnullptr\b"), 2.5),
        (re.compile(r"\b(class|namespace)\s+\w+"), 2.0),
        (re.compile(r"::\w"), 1.5),
        (re.compile(r"\b(vector|string|map|unique_ptr|shared_ptr)\s*<"), 2.5),
        (re.compile(r"\b(public|private|protected)\s*:"), 2.0),
        (re.compile(r"\b(new|delete)\b"), 0.8),
    ],
    "go": [
        (re.compile(r"^\s*package\s+\w+", re.M), 4.0),
        (re.compile(r"\bfunc\s+(\(\s*\w+\s+[*]?\w+\s*\)\s*)?\w+\s*\("), 3.5),
        (re.compile(r":="), 3.0),
        (re.compile(r"^\s*import\s+\(", re.M), 3.0),
        (re.compile(r"\bfmt\.(Print|Sprintf|Errorf)"), 2.5),
        (re.compile(r"\b(chan|defer|goroutine|go\s+func)\b"), 2.5),
        (re.compile(r"\binterface\s*\{\s*\}"), 2.0),
        (re.compile(r"\berr\s*!=\s*nil\b"), 2.5),
        (re.compile(r"\bfunc\b"), 1.0),
    ],
    "javascript": [
        (re.compile(r"\b(const|let)\s+\w+\s*="), 2.5),
        (re.compile(r"=>"), 2.0),
        (re.compile(r"\bfunction\b"), 2.0),
        (re.compile(r"\b(console\.(log|error)|require|module\.exports)\b"), 3.0),
        (re.compile(r"\bdocument\.|window\.|=>\s*\{"), 1.5),
        (re.compile(r"===|!=="), 1.5),
        (re.compile(r"\b(async|await|Promise)\b"), 1.5),
        (re.compile(r"\bexport\s+(default|const|function)\b"), 2.0),
    ],
    "typescript": [
        (re.compile(r":\s*(string|number|boolean|void|any|unknown|never)\b"), 4.0),
        (re.compile(r"\binterface\s+\w+"), 4.0),
        (re.compile(r"\btype\s+\w+\s*="), 3.5),
        (re.compile(r"\benum\s+\w+"), 3.0),
        (re.compile(r"\bimplements\b|\bimport\s+type\b"), 3.0),
        (re.compile(r"\b(public|private|protected|readonly)\s+\w+\s*[:;]"), 2.5),
        (re.compile(r"\bas\s+\w+"), 1.5),
        (re.compile(r"<\w+>\s*\("), 1.5),
        (re.compile(r"\b(const|let)\s+\w+\s*:"), 3.0),
    ],
    "php": [
        (re.compile(r"<\?php"), 5.0),
        (re.compile(r"\$\w+"), 2.0),
        (re.compile(r"\becho\b|\bprint\b"), 1.5),
        (re.compile(r"->\w+"), 1.0),
        (re.compile(r"\b(function|public|private)\s+\w+\s*\("), 1.5),
        (re.compile(r"\$_(GET|POST|REQUEST|SESSION|COOKIE)\b"), 3.5),
        (re.compile(r"\b(mysqli|PDO|array)\s*\(|\bnamespace\s+\w+"), 2.0),
        (re.compile(r"::\w"), 1.0),
    ],
    "ruby": [
        (re.compile(r"^\s*def\s+\w+", re.M), 3.0),
        (re.compile(r"^\s*end\s*$", re.M), 2.5),
        (re.compile(r"\b(puts|require|require_relative|attr_accessor)\b"), 3.0),
        (re.compile(r"@\w+"), 1.5),
        (re.compile(r"\bdo\s*\|"), 2.5),
        (re.compile(r"\belsif\b|\bnil\b|\bunless\b"), 2.0),
        (re.compile(r"=>\s*"), 1.0),
        (re.compile(r"\.(each|map|select)\b"), 1.5),
    ],
    "csharp": [
        (re.compile(r"\busing\s+System"), 4.0),
        (re.compile(r"\bnamespace\s+\w+"), 3.0),
        (re.compile(r"\bConsole\.(Write|WriteLine|ReadLine)"), 3.5),
        (re.compile(r"\b(public|private|protected|internal)\s+(static\s+)?(void|int|string|bool|var)\b"), 2.5),
        (re.compile(r"\b(var|string|bool)\s+\w+\s*="), 1.5),
        (re.compile(r"\[\w+(\(.*\))?\]\s*$", re.M), 2.0),
        (re.compile(r"=>\s*"), 1.0),
        (re.compile(r"\bnew\s+\w+\s*\("), 1.0),
    ],
}

_MAX_HITS_PER_SIG = 4  # cap so a repeated token can't dominate


@dataclass
class LangGuess:
    language: str | None
    confidence: float
    scores: dict[str, float] = field(default_factory=dict)


def _heuristic_scores(code: str) -> dict[str, float]:
    scores: dict[str, float] = {}
    for lang, sigs in _SIGNATURES.items():
        total = 0.0
        for pat, weight in sigs:
            hits = min(len(pat.findall(code)), _MAX_HITS_PER_SIG)
            total += hits * weight
        scores[lang] = total
    return scores


def _parse_error_ratio(code: str, lang: str) -> float:
    parser = get_parser_singleton()
    if not parser.tree_sitter_available:
        return 0.5
    try:
        tree = parser._get_parser(lang).parse(code.encode("utf-8", "ignore"))
    except Exception:
        return 1.0
    errors = total = 0
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        total += 1
        if n.type == "ERROR" or n.is_missing:
            errors += 1
        stack.extend(n.children)
    return errors / max(1, total)


def detect_language_from_content(code: str) -> LangGuess:
    """Guess the language of a raw code fragment."""
    code = code or ""
    if len(code.strip()) < 3:
        return LangGuess(None, 0.0, {})

    heur = _heuristic_scores(code)
    # Refine by parse cleanliness: scale each score by (1 - error_ratio).
    combined: dict[str, float] = {}
    for lang in SUPPORTED_LANGUAGES:
        err = _parse_error_ratio(code, lang)
        # +0.5 base so parse-cleanliness still ranks languages with 0 heuristics
        combined[lang] = (heur.get(lang, 0.0) + 0.5) * (1.0 - min(0.95, err))

    best = max(combined, key=combined.get)
    total = sum(combined.values())
    confidence = combined[best] / total if total > 0 else 0.0

    # If nothing matched any heuristic at all, low confidence.
    if sum(heur.values()) == 0:
        confidence = min(confidence, 0.4)

    return LangGuess(best, round(confidence, 4),
                     {k: round(v, 3) for k, v in combined.items()})
