"""Similarity matcher — finds the nearest known vulnerability to a code query.

Prototype backend: in-memory TF-IDF + cosine over the vulnerable corpus. This
implements the proposal's "structural clone / vector search" step behind a
clean interface; a Qdrant + GNN-embedding backend can replace it later without
changing the API (see ``settings.vector_backend``).
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from ..config import MODELS_DIR
from ..db import get_session
from ..db.models import CodeSample
from ..ml.features import code_tokens

_MATCHER_PATH = MODELS_DIR / "matcher.joblib"


@dataclass
class Match:
    cve_id: Optional[str]
    cwe_id: Optional[str]
    similarity: float
    func_name: Optional[str]
    source: Optional[str]
    snippet: Optional[str]


class CodeMatcher:
    def __init__(self):
        self.vectorizer: Optional[TfidfVectorizer] = None
        self.matrix = None
        self.payloads: list[dict] = []

    # -- build / persist ---------------------------------------------------
    def build_from_db(self, only_vulnerable: bool = True) -> int:
        with get_session() as s:
            q = s.query(CodeSample)
            if only_vulnerable:
                q = q.filter(CodeSample.label == 1)
            rows = q.all()
            corpus, payloads = [], []
            for r in rows:
                corpus.append(" ".join(code_tokens(r.code)))
                payloads.append({
                    "cve_id": r.cve_id, "cwe_id": r.cwe_id,
                    "func_name": r.func_name, "source": r.source,
                    "language": r.language,
                    "snippet": (r.code or "")[:400],
                })
        if not corpus:
            self.vectorizer, self.matrix, self.payloads = None, None, []
            return 0
        self.vectorizer = TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)
        self.matrix = self.vectorizer.fit_transform(corpus)
        self.payloads = payloads
        return len(payloads)

    def save(self, path: Optional[str] = None) -> None:
        path = path or _MATCHER_PATH
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {"vectorizer": self.vectorizer, "matrix": self.matrix, "payloads": self.payloads},
            path,
        )

    @classmethod
    def load(cls, path: Optional[str] = None) -> "CodeMatcher":
        path = path or _MATCHER_PATH
        data = joblib.load(path)
        m = cls()
        m.vectorizer = data["vectorizer"]
        m.matrix = data["matrix"]
        m.payloads = data["payloads"]
        return m

    # -- query -------------------------------------------------------------
    def query(self, code: str, language: Optional[str] = None,
              top_k: int = 5) -> list[Match]:
        if self.vectorizer is None or self.matrix is None or not self.payloads:
            return []
        vec = self.vectorizer.transform([" ".join(code_tokens(code))])
        sims = cosine_similarity(vec, self.matrix).ravel()
        order = np.argsort(-sims)   # full ranking, then filter by language
        out: list[Match] = []
        for i in order:
            p = self.payloads[i]
            if language and p.get("language") and p["language"] != language:
                continue
            if sims[i] <= 0.0:
                break
            out.append(Match(
                cve_id=p.get("cve_id"), cwe_id=p.get("cwe_id"),
                similarity=round(float(sims[i]), 4),
                func_name=p.get("func_name"), source=p.get("source"),
                snippet=p.get("snippet"),
            ))
            if len(out) >= top_k:
                break
        return out


_SINGLETON: Optional[CodeMatcher] = None


def get_matcher(rebuild: bool = False) -> CodeMatcher:
    """Load the persisted matcher, or build it from the DB on first use."""
    global _SINGLETON
    if _SINGLETON is not None and not rebuild:
        return _SINGLETON
    if _MATCHER_PATH.exists() and not rebuild:
        try:
            _SINGLETON = CodeMatcher.load()
            return _SINGLETON
        except Exception:
            pass
    m = CodeMatcher()
    m.build_from_db()
    try:
        m.save()
    except Exception:
        pass
    _SINGLETON = m
    return m
