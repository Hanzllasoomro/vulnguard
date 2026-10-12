"""SARIF 2.1.0 export.

Static Analysis Results Interchange Format — the standard JSON schema consumed
by GitHub code-scanning, Azure DevOps, and most security dashboards. Exporting
SARIF is what turns VulnGuard from a demo into something that plugs into real
CI/CD pipelines.
"""
from __future__ import annotations

from typing import Optional

from .. import __version__
from ..remediation import CWE_ADVICE

SARIF_VERSION = "2.1.0"
_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

# Map our score to a SARIF level.
def _level(score: float, is_vuln: bool) -> str:
    if not is_vuln:
        return "note"
    if score >= 0.85:
        return "error"
    if score >= 0.6:
        return "warning"
    return "note"


def _rules_from_findings(findings: list) -> tuple[list, dict]:
    """Build the SARIF rule catalog (one rule per distinct CWE)."""
    rules, index = [], {}
    for f in findings:
        cwe = f.get("cwe") or "CWE-unknown"
        if cwe in index:
            continue
        advice = CWE_ADVICE.get(cwe, {})
        index[cwe] = len(rules)
        rules.append({
            "id": cwe,
            "name": advice.get("category", cwe).replace(" ", ""),
            "shortDescription": {"text": advice.get("category", cwe)},
            "fullDescription": {"text": advice.get("advice", "Potential vulnerability.")},
            "helpUri": f"https://cwe.mitre.org/data/definitions/{cwe.replace('CWE-', '')}.html",
            "properties": {"tags": ["security", cwe]},
        })
    return rules, index


def to_sarif(scan_result_dict: dict, *, tool_uri: str = "https://example.local/vulnguard") -> dict:
    """Convert a ScanResult.to_dict() into a SARIF 2.1.0 log."""
    findings = [f for f in scan_result_dict.get("findings", []) if f.get("is_vulnerable")]
    rules, rule_index = _rules_from_findings(findings)

    results = []
    for f in findings:
        cwe = f.get("cwe") or "CWE-unknown"
        msg = f"{cwe}: potential vulnerability in {f.get('func_name', '<fn>')}"
        if f.get("signals"):
            msg += " — " + "; ".join(f["signals"][:2])
        results.append({
            "ruleId": cwe,
            "ruleIndex": rule_index.get(cwe, 0),
            "level": _level(float(f.get("score", 0)), True),
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("file", "")},
                    "region": {
                        "startLine": max(1, int(f.get("start_line", 1))),
                        "endLine": max(1, int(f.get("end_line", f.get("start_line", 1)))),
                    },
                }
            }],
            "properties": {"score": f.get("score"), "function": f.get("func_name")},
        })

    return {
        "version": SARIF_VERSION,
        "$schema": _SCHEMA,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "VulnGuard",
                    "informationUri": tool_uri,
                    "version": __version__,
                    "rules": rules,
                }
            },
            "results": results,
            "properties": {"summary": scan_result_dict.get("summary", {})},
        }],
    }
