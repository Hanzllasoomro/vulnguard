"""Relational schema.

Mirrors the CVEfixes five-level granularity (repository → CVE → commit → file →
method) and adds VulnGuard-specific tables:

  * ``CodeSample``  — the unified, ML-facing view (one row = one labelled code
    fragment, vulnerable or fixed), the table the detector actually trains on.
  * ``RepairPattern`` — mined "before → after" fix patterns (input validation
    added, unsafe call replaced, bounds check inserted, ...).
  * ``Detection`` — a record of the detector being run on user-submitted code.
"""
from __future__ import annotations

import datetime as dt
from typing import Optional

from sqlalchemy import (
    String, Text, Integer, Float, ForeignKey, DateTime, JSON, Index, func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .base import Base


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class Repository(Base):
    __tablename__ = "repositories"

    id: Mapped[int] = mapped_column(primary_key=True)
    url: Mapped[str] = mapped_column(String(512), unique=True, index=True)
    name: Mapped[Optional[str]] = mapped_column(String(256))
    owner: Mapped[Optional[str]] = mapped_column(String(256))
    language: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    description: Mapped[Optional[str]] = mapped_column(Text)
    stars: Mapped[Optional[int]] = mapped_column(Integer)

    commits: Mapped[list["Commit"]] = relationship(back_populates="repository")


class CVE(Base):
    __tablename__ = "cves"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    cwe_id: Mapped[Optional[str]] = mapped_column(String(32), index=True)
    severity: Mapped[Optional[str]] = mapped_column(String(16))
    cvss_score: Mapped[Optional[float]] = mapped_column(Float)
    published: Mapped[Optional[dt.datetime]] = mapped_column(DateTime)
    description: Mapped[Optional[str]] = mapped_column(Text)
    source: Mapped[Optional[str]] = mapped_column(String(32))  # nvd / osv / cvefixes

    commits: Mapped[list["Commit"]] = relationship(back_populates="cve")


class Commit(Base):
    __tablename__ = "commits"

    hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    repo_id: Mapped[Optional[int]] = mapped_column(ForeignKey("repositories.id"), index=True)
    cve_id: Mapped[Optional[str]] = mapped_column(ForeignKey("cves.cve_id"), index=True)
    author: Mapped[Optional[str]] = mapped_column(String(256))
    message: Mapped[Optional[str]] = mapped_column(Text)
    committed_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime)
    num_files: Mapped[Optional[int]] = mapped_column(Integer)

    repository: Mapped[Optional[Repository]] = relationship(back_populates="commits")
    cve: Mapped[Optional[CVE]] = relationship(back_populates="commits")
    file_changes: Mapped[list["FileChange"]] = relationship(back_populates="commit")


class FileChange(Base):
    __tablename__ = "file_changes"

    id: Mapped[int] = mapped_column(primary_key=True)
    commit_hash: Mapped[str] = mapped_column(ForeignKey("commits.hash"), index=True)
    filename: Mapped[Optional[str]] = mapped_column(String(512))
    old_path: Mapped[Optional[str]] = mapped_column(String(512))
    new_path: Mapped[Optional[str]] = mapped_column(String(512))
    language: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    change_type: Mapped[Optional[str]] = mapped_column(String(32))  # modified/added/...
    lines_added: Mapped[Optional[int]] = mapped_column(Integer)
    lines_deleted: Mapped[Optional[int]] = mapped_column(Integer)
    code_before: Mapped[Optional[str]] = mapped_column(Text)
    code_after: Mapped[Optional[str]] = mapped_column(Text)

    commit: Mapped[Optional[Commit]] = relationship(back_populates="file_changes")


class CodeSample(Base):
    """One labelled code fragment — the unit the ML detector consumes.

    ``label``: 1 = vulnerable, 0 = safe/fixed.
    ``granularity``: 'function' | 'file' | 'snippet'.
    """
    __tablename__ = "code_samples"

    id: Mapped[int] = mapped_column(primary_key=True)
    code: Mapped[str] = mapped_column(Text)
    language: Mapped[str] = mapped_column(String(64), index=True)
    label: Mapped[int] = mapped_column(Integer, index=True)
    granularity: Mapped[str] = mapped_column(String(32), default="function")

    cve_id: Mapped[Optional[str]] = mapped_column(String(32), index=True)
    cwe_id: Mapped[Optional[str]] = mapped_column(String(32), index=True)
    commit_hash: Mapped[Optional[str]] = mapped_column(String(64), index=True)
    func_name: Mapped[Optional[str]] = mapped_column(String(256))
    source: Mapped[Optional[str]] = mapped_column(String(32))  # cvefixes/github/osv/sample/synthetic
    split: Mapped[Optional[str]] = mapped_column(String(8), default="train")  # train/test
    meta: Mapped[Optional[dict]] = mapped_column(JSON)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=_utcnow)

    __table_args__ = (Index("ix_sample_lang_label", "language", "label"),)


class RepairPattern(Base):
    __tablename__ = "repair_patterns"

    id: Mapped[int] = mapped_column(primary_key=True)
    cwe_id: Mapped[Optional[str]] = mapped_column(String(32), index=True)
    category: Mapped[Optional[str]] = mapped_column(String(64), index=True)  # validation/memory/authz/...
    language: Mapped[Optional[str]] = mapped_column(String(64))
    description: Mapped[Optional[str]] = mapped_column(Text)
    before_snippet: Mapped[Optional[str]] = mapped_column(Text)
    after_snippet: Mapped[Optional[str]] = mapped_column(Text)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    cve_id: Mapped[Optional[str]] = mapped_column(String(32))


class Detection(Base):
    """A run of the detector against user-submitted code (dashboard/IDE/API)."""
    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=_utcnow, index=True)
    language: Mapped[Optional[str]] = mapped_column(String(64))
    code: Mapped[Optional[str]] = mapped_column(Text)
    is_vulnerable: Mapped[Optional[bool]]
    score: Mapped[Optional[float]] = mapped_column(Float)
    predicted_cwe: Mapped[Optional[str]] = mapped_column(String(32))
    matched_cve: Mapped[Optional[str]] = mapped_column(String(32))
    match_similarity: Mapped[Optional[float]] = mapped_column(Float)
    detector: Mapped[Optional[str]] = mapped_column(String(64))
    result: Mapped[Optional[dict]] = mapped_column(JSON)
