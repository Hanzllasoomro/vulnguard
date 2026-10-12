"""OSV.dev collector — discovers real CVE→fix-commit links automatically.

OSV aggregates advisories across ecosystems. For each vulnerability we extract:
  * the aliased CVE id,
  * the CWE (from `database_specific`),
  * any GitHub *fix commit* URLs (references of type FIX, or `fixed` git events).

These commit URLs are then handed to :class:`GitHubCollector`, so no commit
hashes are ever hard-coded — the pipeline finds live, real fixes on its own.
"""
from __future__ import annotations

from typing import Iterator, Optional

from .http import HttpClient

_QUERY = "https://api.osv.dev/v1/query"
_VULN = "https://api.osv.dev/v1/vulns/{id}"


class OSVCollector:
    def __init__(self):
        self.http = HttpClient()

    # -- discovery ---------------------------------------------------------
    def vulns_for_package(self, name: str, ecosystem: str,
                          limit: int = 50) -> list[dict]:
        """POST query for a package; returns raw OSV vuln records."""
        try:
            resp = self.http.session.post(
                _QUERY, json={"package": {"name": name, "ecosystem": ecosystem}},
                timeout=30,
            )
            if resp.status_code != 200:
                return []
            return (resp.json().get("vulns") or [])[:limit]
        except Exception:
            return []

    def iter_fix_commits(self, packages: list[tuple[str, str]],
                         limit_per_pkg: int = 30) -> Iterator[tuple[str, dict]]:
        """Yield (github_commit_url, {cve_id, cwe_id}) across given packages.

        packages: list of (name, ecosystem), e.g. ("Pillow", "PyPI").
        """
        for name, ecosystem in packages:
            for v in self.vulns_for_package(name, ecosystem, limit_per_pkg):
                cve_id = _pick_cve(v)
                cwe_id = _pick_cwe(v)
                for url in _fix_commit_urls(v):
                    yield url, {"cve_id": cve_id, "cwe_id": cwe_id}

    def enrich(self, osv_or_cve_id: str) -> Optional[dict]:
        data = self.http.get_json(_VULN.format(id=osv_or_cve_id))
        if not data:
            return None
        return {
            "cve_id": _pick_cve(data),
            "cwe_id": _pick_cwe(data),
            "summary": data.get("summary"),
            "details": data.get("details"),
        }


# --- extraction helpers ----------------------------------------------------
def _pick_cve(v: dict) -> Optional[str]:
    if str(v.get("id", "")).startswith("CVE-"):
        return v["id"]
    for alias in v.get("aliases", []) or []:
        if str(alias).startswith("CVE-"):
            return alias
    return None


def _pick_cwe(v: dict) -> Optional[str]:
    ds = v.get("database_specific") or {}
    cwes = ds.get("cwe_ids") or ds.get("cwes")
    if isinstance(cwes, list) and cwes:
        return cwes[0]
    for aff in v.get("affected", []) or []:
        ads = aff.get("database_specific") or {}
        c = ads.get("cwe_ids") or ads.get("cwes")
        if isinstance(c, list) and c:
            return c[0]
    return None


def _fix_commit_urls(v: dict) -> list[str]:
    urls: list[str] = []
    for ref in v.get("references", []) or []:
        url = ref.get("url", "")
        if ref.get("type") == "FIX" and "github.com" in url and "/commit/" in url:
            urls.append(url)
    # git-range "fixed" events → synthesise commit URLs when repo is known
    for aff in v.get("affected", []) or []:
        for rng in aff.get("ranges", []) or []:
            if rng.get("type") != "GIT":
                continue
            repo = rng.get("repo", "")
            if "github.com" not in repo:
                continue
            base = repo[:-4] if repo.endswith(".git") else repo
            for ev in rng.get("events", []) or []:
                sha = ev.get("fixed")
                if sha:
                    urls.append(f"{base}/commit/{sha}")
    # de-dup preserving order
    seen, out = set(), []
    for u in urls:
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out
