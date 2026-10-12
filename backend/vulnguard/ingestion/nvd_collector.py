"""NVD 2.0 collector — CVE metadata enrichment (CWE, CVSS, severity).

Used to enrich samples with authoritative CWE/severity from the National
Vulnerability Database. Honours an optional API key (higher rate limit).
"""
from __future__ import annotations

from typing import Optional

from ..config import settings
from .http import HttpClient

_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NVDCollector:
    def __init__(self, api_key: Optional[str] = None):
        headers = {}
        key = api_key or settings.nvd_api_key
        if key:
            headers["apiKey"] = key
        self.http = HttpClient(base_headers=headers)

    def cve_metadata(self, cve_id: str) -> Optional[dict]:
        data = self.http.get_json(_CVE_API, params={"cveId": cve_id})
        if not data or not data.get("vulnerabilities"):
            return None
        cve = data["vulnerabilities"][0]["cve"]
        cwe = None
        for w in cve.get("weaknesses", []) or []:
            for d in w.get("description", []) or []:
                if str(d.get("value", "")).startswith("CWE-"):
                    cwe = d["value"]
                    break
            if cwe:
                break
        score = severity = None
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                m = metrics[key][0]
                score = m["cvssData"].get("baseScore")
                severity = m.get("baseSeverity") or m["cvssData"].get("baseSeverity")
                break
        desc = ""
        for d in cve.get("descriptions", []) or []:
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        return {"cve_id": cve_id, "cwe_id": cwe, "cvss_score": score,
                "severity": severity, "description": desc}
