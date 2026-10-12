"""Feature extraction transformers (scikit-learn compatible).

Two complementary views of a code fragment are fused:

  1. **Lexical** — TF-IDF over code tokens (identifiers, operators, API names).
     Captures "what the code says".
  2. **Structural** — numeric metrics (LOC, cyclomatic complexity, dangerous
     API counts, pointer usage, ...) plus a language one-hot. Captures "how the
     code is shaped" and is highly interpretable for the dashboard.

Input ``X`` is a list of dicts: ``{"code": str, "language": str}``.
"""
from __future__ import annotations

import re
from typing import Iterable

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

from ..features.metrics import structural_metrics

SUPPORTED_LANGS = ("c", "cpp", "java", "python")
_METRIC_KEYS = (
    "loc", "nloc", "num_chars", "cyclomatic", "max_nesting",
    "num_dangerous_apis", "num_pointers", "num_calls", "has_alloc", "has_free",
)

# Code-aware tokenizer: identifiers, numbers, and individual operators/punct.
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z_0-9]*|[0-9]+|[^\sA-Za-z0-9]")
# Remove any "cwe<number>" substring so synthetic sample names can't leak the
# label into the model (prevents CWE-classifier data leakage / over-fitting).
_LEAK_RE = re.compile(r"cwe[\s_-]?\d+", re.IGNORECASE)


def code_tokens(code: str) -> list[str]:
    scrubbed = _LEAK_RE.sub(" ", code or "")
    return _TOKEN_RE.findall(scrubbed)


def _as_code_text(X: Iterable[dict]) -> list[str]:
    return [" ".join(code_tokens(x.get("code", ""))) for x in X]


class CodeTextExtractor(BaseEstimator, TransformerMixin):
    """Pull tokenized code text out of the dict records for TfidfVectorizer."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        return _as_code_text(X)


class StructuralFeatures(BaseEstimator, TransformerMixin):
    """Numeric structural metrics + language one-hot → dense matrix."""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        rows = []
        for rec in X:
            code = rec.get("code", "")
            lang = (rec.get("language") or "").lower()
            m = structural_metrics(code, lang)
            vec = [m[k] for k in _METRIC_KEYS]
            vec.extend(1.0 if lang == L else 0.0 for L in SUPPORTED_LANGS)
            rows.append(vec)
        return np.asarray(rows, dtype=np.float64)

    def get_feature_names_out(self, input_features=None):
        return np.asarray(list(_METRIC_KEYS) + [f"lang_{L}" for L in SUPPORTED_LANGS])
