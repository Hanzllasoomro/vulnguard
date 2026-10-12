"""CVEfixes dump loader (proposal data option 3).

Bulk-loads the pre-built **CVEfixes** SQLite database (downloaded from Zenodo,
Bhandari et al. 2021) into VulnGuard's schema. CVEfixes stores pre/post patch
code at method level in its ``method_change`` table (columns ``code``,
``before_change``, ``name``, ``programming_language`` linked via
``file_change`` → ``commits`` → ``fixes`` → ``cve``).

We map each method's before/after into two :class:`CodeSample` rows
(vulnerable / fixed) so the detector can train on real CVE fixes at scale.

Usage:
    python -m vulnguard.scripts.ingest cvefixes --db path/to/CVEfixes.db
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Iterator

from ..features.parser import SUPPORTED_LANGUAGES
from .persist import upsert_samples

# CVEfixes uses full language names; map to ours.
_LANG_MAP = {
    "c": "c", "c++": "cpp", "cpp": "cpp", "java": "java", "python": "python",
}


def _norm_lang(v: str | None) -> str | None:
    return _LANG_MAP.get((v or "").strip().lower())


def iter_method_samples(db_path: str, limit: int | None = None) -> Iterator[dict]:
    """Stream labelled samples from a CVEfixes SQLite database."""
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"CVEfixes DB not found: {db_path}")
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    # Join method_change → file_change → commits → fixes → cve for metadata.
    # Left joins keep methods even when metadata is partial.
    query = """
        SELECT mc.name              AS func_name,
               mc.code              AS code_after,
               mc.before_change     AS is_before_flag,
               fc.programming_language AS lang,
               fc.hash              AS commit_hash,
               f.cve_id             AS cve_id
        FROM method_change mc
        LEFT JOIN file_change fc ON mc.file_change_id = fc.file_change_id
        LEFT JOIN commits c      ON fc.hash = c.hash
        LEFT JOIN fixes f        ON c.hash = f.hash
    """
    if limit:
        query += f" LIMIT {int(limit)}"
    try:
        cursor = conn.execute(query)
    except sqlite3.OperationalError:
        # Schema variant: method_change carries language + before/after directly.
        conn.close()
        yield from _iter_fallback(db_path, limit)
        return

    count = 0
    for row in cursor:
        lang = _norm_lang(row["lang"])
        code = row["code_after"]
        if not lang or lang not in SUPPORTED_LANGUAGES or not code:
            continue
        # In CVEfixes, `before_change` is a 'True'/'False' flag on which version
        # this method row represents. label 1 = vulnerable (before), 0 = fixed.
        before = str(row["is_before_flag"]).strip().lower() in ("true", "1")
        yield {
            "code": code,
            "language": lang,
            "label": 1 if before else 0,
            "func_name": row["func_name"],
            "commit_hash": row["commit_hash"],
            "cve_id": row["cve_id"],
            "source": "cvefixes",
            "granularity": "function",
        }
        count += 1
    conn.close()


def _iter_fallback(db_path: str, limit: int | None) -> Iterator[dict]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    q = "SELECT * FROM method_change"
    if limit:
        q += f" LIMIT {int(limit)}"
    for row in conn.execute(q):
        d = dict(row)
        lang = _norm_lang(d.get("programming_language") or d.get("lang"))
        if not lang or lang not in SUPPORTED_LANGUAGES:
            continue
        before = d.get("before_change")
        if before is not None:  # flag style
            yield {"code": d.get("code"), "language": lang,
                   "label": 1 if str(before).lower() in ("true", "1") else 0,
                   "func_name": d.get("name"), "source": "cvefixes"}
    conn.close()


def load_cvefixes(db_path: str, limit: int | None = None) -> int:
    """Load a CVEfixes SQLite dump; returns number of samples inserted."""
    return upsert_samples(iter_method_samples(db_path, limit))
