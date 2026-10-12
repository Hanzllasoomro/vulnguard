"""Scan a public GitHub repository by URL.

Fetches the repo file tree via the GitHub API, downloads the supported source
files (capped), and runs them through the repository scanner — turning a repo
URL into a full findings report + SARIF.
"""
from __future__ import annotations

import re
from typing import Optional

from ..config import settings
from ..features.parser import LANG_BY_EXT
from ..ingestion.http import HttpClient
from .repo_scanner import scan_files, ScanResult

_REPO_RE = re.compile(
    r"github\.com[/:](?P<owner>[^/]+)/(?P<repo>[^/#?]+?)(?:\.git)?(?:/(?:tree|blob)/(?P<ref>[^/]+))?/?$")
_API_REPO = "https://api.github.com/repos/{owner}/{repo}"
_API_TREE = "https://api.github.com/repos/{owner}/{repo}/git/trees/{ref}?recursive=1"
_RAW = "https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{path}"


def parse_repo_url(url: str) -> Optional[tuple[str, str, Optional[str]]]:
    m = _REPO_RE.search((url or "").strip())
    if not m:
        return None
    return m.group("owner"), m.group("repo"), m.group("ref")


def scan_github_repo(url: str, *, max_files: int = 150,
                     only_vulnerable: bool = True,
                     token: Optional[str] = None) -> ScanResult:
    parsed = parse_repo_url(url)
    if not parsed:
        raise ValueError("Not a valid GitHub repository URL.")
    owner, repo, ref = parsed
    http = HttpClient(token=token or settings.github_token,
                      base_headers={"Accept": "application/vnd.github+json"})

    if not ref:  # resolve the default branch
        info = http.get_json(_API_REPO.format(owner=owner, repo=repo))
        ref = (info or {}).get("default_branch", "main")

    tree = http.get_json(_API_TREE.format(owner=owner, repo=repo, ref=ref))
    if not tree or "tree" not in tree:
        raise RuntimeError("Could not read the repository tree (private, missing, or rate-limited).")

    blobs = [n for n in tree["tree"]
             if n.get("type") == "blob"
             and ("." + n["path"].rsplit(".", 1)[-1].lower()) in LANG_BY_EXT]
    blobs = blobs[:max_files]

    def _iter():
        for n in blobs:
            txt = http.get_text(_RAW.format(owner=owner, repo=repo, ref=ref, path=n["path"]))
            if txt is not None:
                yield n["path"], txt

    result = scan_files(_iter(), only_vulnerable=only_vulnerable,
                        target=f"github.com/{owner}/{repo}@{ref}")
    result.summary()  # warm
    return result
