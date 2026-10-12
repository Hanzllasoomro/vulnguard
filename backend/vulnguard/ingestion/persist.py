"""Persistence helpers shared by all ingestion paths."""
from __future__ import annotations

import hashlib
from typing import Iterable

from sqlalchemy import func, select

from ..db import get_session
from ..db.models import CodeSample


def _fingerprint(code: str, label: int) -> str:
    norm = " ".join(code.split())  # whitespace-insensitive dedupe
    return hashlib.sha1(f"{label}:{norm}".encode("utf-8", "ignore")).hexdigest()


def upsert_samples(samples: Iterable[dict]) -> int:
    """Insert code samples, skipping near-duplicates. Returns count inserted.

    Each dict: {code, language, label, ...optional: cve_id, cwe_id, commit_hash,
    func_name, source, granularity, split, meta}
    """
    inserted = 0
    with get_session() as s:
        seen: set[str] = set()
        for (meta,) in s.execute(select(CodeSample.meta)).all():
            if isinstance(meta, dict) and meta.get("fp"):
                seen.add(meta["fp"])
        for raw in samples:
            code = (raw.get("code") or "").strip()
            if not code or len(code) < 12:
                continue
            label = int(raw.get("label", 0))
            fp = _fingerprint(code, label)
            if fp in seen:
                continue
            seen.add(fp)
            meta = dict(raw.get("meta") or {})
            meta["fp"] = fp
            s.add(CodeSample(
                code=code,
                language=(raw.get("language") or "unknown").lower(),
                label=label,
                granularity=raw.get("granularity", "function"),
                cve_id=raw.get("cve_id"),
                cwe_id=raw.get("cwe_id"),
                commit_hash=raw.get("commit_hash"),
                func_name=raw.get("func_name"),
                source=raw.get("source"),
                split=raw.get("split", "train"),
                meta=meta,
            ))
            inserted += 1
    return inserted


def dataset_stats() -> dict:
    with get_session() as s:
        total = s.scalar(select(func.count()).select_from(CodeSample)) or 0
        by_lang = dict(s.execute(
            select(CodeSample.language, func.count()).group_by(CodeSample.language)
        ).all())
        by_label = dict(s.execute(
            select(CodeSample.label, func.count()).group_by(CodeSample.label)
        ).all())
        by_source = dict(s.execute(
            select(CodeSample.source, func.count()).group_by(CodeSample.source)
        ).all())
    return {
        "total": total,
        "by_language": by_lang,
        "by_label": {"safe": by_label.get(0, 0), "vulnerable": by_label.get(1, 0)},
        "by_source": by_source,
    }
