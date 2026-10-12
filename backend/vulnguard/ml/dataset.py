"""Assemble the training/eval dataset from the database."""
from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select

from ..db import get_session
from ..db.models import CodeSample


@dataclass
class Dataset:
    records: list[dict] = field(default_factory=list)   # {code, language}
    labels: list[int] = field(default_factory=list)
    cwes: list[str | None] = field(default_factory=list)
    sources: list[str | None] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.records)

    @property
    def label_counts(self) -> dict[int, int]:
        return {0: self.labels.count(0), 1: self.labels.count(1)}


def load_dataset(split: str | None = None, languages: list[str] | None = None) -> Dataset:
    ds = Dataset()
    with get_session() as s:
        stmt = select(
            CodeSample.code, CodeSample.language, CodeSample.label,
            CodeSample.cwe_id, CodeSample.source,
        )
        if split:
            stmt = stmt.where(CodeSample.split == split)
        if languages:
            stmt = stmt.where(CodeSample.language.in_(languages))
        for code, language, label, cwe, source in s.execute(stmt):
            if not code:
                continue
            ds.records.append({"code": code, "language": language})
            ds.labels.append(int(label))
            ds.cwes.append(cwe)
            ds.sources.append(source)
    return ds
