"""Function-level patch untangling.

Given the pre-patch and post-patch version of a file, isolate *only* the
functions whose body actually changed across the fix commit. This is a
lightweight, deterministic stand-in for the proposal's program-slicing
"Automated Patch Untangling" contribution:

  * a function changed by the commit  →  before = vulnerable (1), after = safe (0)
  * a function untouched by the commit →  ignored (refactoring / context noise)

Later this can be upgraded to CPG data-dependence slicing without changing the
sample schema it emits.
"""
from __future__ import annotations

from ..features.parser import get_parser_singleton


def _normalize(code: str) -> str:
    return " ".join(code.split())


def changed_function_samples(
    before_code: str | None,
    after_code: str | None,
    language: str,
    *,
    cve_id: str | None = None,
    cwe_id: str | None = None,
    commit_hash: str | None = None,
    source: str | None = None,
) -> list[dict]:
    parser = get_parser_singleton()
    before = {f.name: f for f in parser.extract_functions(before_code or "", language)}
    after = {f.name: f for f in parser.extract_functions(after_code or "", language)}

    samples: list[dict] = []
    common_meta = {"cve_id": cve_id, "cwe_id": cwe_id,
                   "commit_hash": commit_hash, "source": source, "language": language}

    for name, bfunc in before.items():
        afunc = after.get(name)
        if afunc is None:
            # function removed by the fix — treat the removed body as vulnerable
            samples.append({**common_meta, "code": bfunc.code, "label": 1,
                            "func_name": name, "meta": {"change": "removed"}})
            continue
        if _normalize(bfunc.code) != _normalize(afunc.code):
            samples.append({**common_meta, "code": bfunc.code, "label": 1,
                            "func_name": name, "meta": {"change": "modified"}})
            samples.append({**common_meta, "code": afunc.code, "label": 0,
                            "func_name": name, "meta": {"change": "fixed"}})

    for name, afunc in after.items():
        if name not in before:
            # newly added function in a fix commit — most likely safe helper code
            samples.append({**common_meta, "code": afunc.code, "label": 0,
                            "func_name": name, "meta": {"change": "added"}})
    return samples
