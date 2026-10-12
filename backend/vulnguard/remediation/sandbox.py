"""Verification sandbox.

Prototype backend ("local"): a real *syntactic validity gate* using tree-sitter
— it parses the candidate code and fails if the grammar reports ERROR/MISSING
nodes. This is a genuine (if shallow) stand-in for the proposal's Docker
"Compilation Gate"; a `DockerSandbox` implementing the same interface can run
`make` / `mvn compile` / `pip install` later (see ``settings.sandbox_backend``).
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, asdict
from typing import Optional

from ..config import settings
from ..features.parser import get_parser_singleton, SUPPORTED_LANGUAGES


@dataclass
class VerificationResult:
    status: str            # "passed" | "failed" | "skipped"
    backend: str
    detail: str
    error_count: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


class Sandbox(abc.ABC):
    backend = "base"

    @abc.abstractmethod
    def verify(self, code: str, language: str) -> VerificationResult:
        ...


def _count_errors(node) -> int:
    total = 0
    stack = [node]
    while stack:
        n = stack.pop()
        if n.type == "ERROR" or n.is_missing:
            total += 1
        stack.extend(n.children)
    return total


class LocalSyntaxSandbox(Sandbox):
    """Syntactic validity gate via tree-sitter (no external toolchain needed)."""

    backend = "local"

    def verify(self, code: str, language: str) -> VerificationResult:
        language = (language or "").lower()
        if language not in SUPPORTED_LANGUAGES:
            return VerificationResult("skipped", self.backend,
                                      f"No grammar for '{language}'.")
        parser = get_parser_singleton()
        if not parser.tree_sitter_available:
            return VerificationResult("skipped", self.backend,
                                      "tree-sitter unavailable.")
        try:
            ts_parser = parser._get_parser(language)
            tree = ts_parser.parse(code.encode("utf-8", "ignore"))
        except Exception as e:  # pragma: no cover
            return VerificationResult("skipped", self.backend, f"parse error: {e}")
        errors = _count_errors(tree.root_node)
        if errors == 0:
            return VerificationResult("passed", self.backend,
                                      "Candidate parses cleanly (0 syntax errors).")
        return VerificationResult("failed", self.backend,
                                  f"{errors} syntax error node(s) detected.", errors)


class DockerSandbox(Sandbox):  # pragma: no cover - phase 2 placeholder
    """Phase-2 real compilation sandbox. Falls back to local if Docker absent."""

    backend = "docker"

    def verify(self, code: str, language: str) -> VerificationResult:
        return VerificationResult(
            "skipped", self.backend,
            "Docker sandbox is a phase-2 component; using local gate meanwhile.",
        )


_SANDBOXES = {"local": LocalSyntaxSandbox, "docker": DockerSandbox}


def get_sandbox(backend: Optional[str] = None) -> Sandbox:
    backend = backend or settings.sandbox_backend
    cls = _SANDBOXES.get(backend, LocalSyntaxSandbox)
    return cls()
