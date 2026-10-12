"""Patch suggestion / abstract remediation.

Prototype strategy (retrieval-based, deterministic and safe):

  1. Look up a CWE-specific remediation strategy from a curated knowledge base.
  2. Retrieve the *paired fixed version* of the closest matched vulnerability
     (same commit + function, label = fixed) as a concrete reference patch.
  3. Run the candidate reference through the verification sandbox.

This mirrors the proposal's "Context-Aware Abstract Program Synthesis" step
without executing untrusted code; a phase-2 LLM (StarCoder/CodeLlama) can plug
in here to adapt the reference fix to the caller's variable scope.
"""
from __future__ import annotations

from typing import Optional

from sqlalchemy import select

from ..db import get_session
from ..db.models import CodeSample
from .sandbox import get_sandbox

# Curated, human-authored remediation guidance keyed by CWE.
CWE_ADVICE: dict[str, dict] = {
    "CWE-89":  {"category": "SQL Injection",
                "advice": "Use parameterised queries / prepared statements; never concatenate user input into SQL."},
    "CWE-78":  {"category": "OS Command Injection",
                "advice": "Avoid shell=True; pass argument lists to exec APIs and validate/allow-list inputs."},
    "CWE-120": {"category": "Buffer Overflow",
                "advice": "Replace unbounded copies (strcpy/sprintf/gets) with bounded variants (strncpy/snprintf/fgets) and check lengths."},
    "CWE-787": {"category": "Out-of-bounds Write",
                "advice": "Validate indices and buffer sizes before writing; prefer safe container APIs."},
    "CWE-22":  {"category": "Path Traversal",
                "advice": "Canonicalise paths and confine to an allow-listed base directory; reject '..' segments."},
    "CWE-476": {"category": "NULL Pointer Dereference",
                "advice": "Check pointers/return values for NULL before dereferencing."},
    "CWE-416": {"category": "Use After Free",
                "advice": "Null out pointers after free; use RAII/smart pointers; avoid dangling references."},
    "CWE-190": {"category": "Integer Overflow",
                "advice": "Use checked arithmetic / width-safe types and validate ranges before allocation."},
    "CWE-798": {"category": "Hard-coded Credentials",
                "advice": "Move secrets to environment variables or a secrets manager; never commit credentials."},
    "CWE-502": {"category": "Insecure Deserialization",
                "advice": "Avoid pickle/native deserialisation of untrusted data; use JSON or safe_load with schemas."},
    "CWE-79":  {"category": "Cross-site Scripting",
                "advice": "Context-aware output encoding/escaping; use framework auto-escaping templates."},
    "CWE-94":  {"category": "Code Injection",
                "advice": "Never eval untrusted input; use a safe parser (JSON/AST) or an allow-list of operations."},
}


def _reference_fix(match) -> Optional[dict]:
    """Find the paired 'fixed' sample for a matched vulnerability."""
    if match is None:
        return None
    with get_session() as s:
        stmt = select(CodeSample).where(CodeSample.label == 0)
        if getattr(match, "func_name", None):
            stmt = stmt.where(CodeSample.func_name == match.func_name)
        if getattr(match, "cwe_id", None):
            stmt = stmt.where(CodeSample.cwe_id == match.cwe_id)
        row = s.execute(stmt.limit(1)).scalars().first()
        if row is None and getattr(match, "cwe_id", None):
            row = s.execute(
                select(CodeSample).where(
                    CodeSample.label == 0, CodeSample.cwe_id == match.cwe_id
                ).limit(1)
            ).scalars().first()
        if row is None:
            return None
        return {"code": row.code, "cve_id": row.cve_id, "cwe_id": row.cwe_id,
                "func_name": row.func_name}


def suggest_remediation(code: str, language: str, *, predicted_cwe: Optional[str],
                        match=None) -> dict:
    cwe = predicted_cwe or (getattr(match, "cwe_id", None) if match else None)
    advice = CWE_ADVICE.get(cwe or "")
    ref = _reference_fix(match)

    from .autofix import generate_fix
    autofix = generate_fix(code, language, cwe).to_dict()

    if not advice and not ref and not autofix.get("available"):
        return {"available": False, "strategy": None, "suggestion": None,
                "reference_fix": None, "verification": None, "autofix": autofix}

    strategy = advice["category"] if advice else "Retrieval-based patch"
    parts = []
    if advice:
        parts.append(f"[{advice['category']}] {advice['advice']}")
    if ref:
        parts.append("A verified reference fix for a similar issue is available below.")
    suggestion = " ".join(parts)

    verification = None
    reference_code = ref["code"] if ref else None
    if reference_code:
        verification = get_sandbox().verify(reference_code, language).to_dict()

    return {
        "available": True,
        "strategy": strategy,
        "suggestion": suggestion,
        "reference_fix": reference_code,
        "verification": verification,
        "autofix": autofix,
    }
