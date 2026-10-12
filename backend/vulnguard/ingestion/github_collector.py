"""Live GitHub fix-commit collector.

Given a GitHub *fix commit* URL, this fetches the pre-patch (parent) and
post-patch versions of every changed source file, then untangles them into
function-level labelled samples. This is the "rolling incremental update"
engine from the proposal's ingestion design.
"""
from __future__ import annotations

import re
from typing import Iterator, Optional

from ..config import settings
from ..features.parser import detect_language, SUPPORTED_LANGUAGES
from .http import HttpClient
from .untangle import changed_function_samples

_COMMIT_RE = re.compile(
    r"github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/commit/(?P<sha>[0-9a-f]{7,40})"
)
_RAW = "https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{path}"
_API_COMMIT = "https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
_MAX_FILE_BYTES = 200_000


def parse_commit_url(url: str) -> Optional[tuple[str, str, str]]:
    m = _COMMIT_RE.search(url or "")
    if not m:
        return None
    return m.group("owner"), m.group("repo"), m.group("sha")


class GitHubCollector:
    def __init__(self, token: Optional[str] = None):
        self.http = HttpClient(
            token=token or settings.github_token,
            base_headers={"Accept": "application/vnd.github+json"},
        )

    def collect_commit(self, url: str, *, cve_id: Optional[str] = None,
                       cwe_id: Optional[str] = None) -> list[dict]:
        parsed = parse_commit_url(url)
        if not parsed:
            return []
        owner, repo, sha = parsed
        data = self.http.get_json(_API_COMMIT.format(owner=owner, repo=repo, sha=sha))
        if not data:
            return []
        parents = data.get("parents") or []
        if not parents:
            return []
        parent_sha = parents[0]["sha"]
        samples: list[dict] = []
        for f in data.get("files", []):
            path = f.get("filename", "")
            lang = detect_language(path)
            if lang not in SUPPORTED_LANGUAGES:
                continue
            if f.get("status") not in ("modified", "renamed", "changed"):
                continue
            before = self._raw(owner, repo, parent_sha, f.get("previous_filename", path))
            after = self._raw(owner, repo, sha, path)
            if before is None and after is None:
                continue
            samples.extend(changed_function_samples(
                before, after, lang, cve_id=cve_id, cwe_id=cwe_id,
                commit_hash=sha, source="github",
            ))
        return samples

    def collect_many(self, urls: Iterator[tuple[str, dict]]) -> list[dict]:
        """urls: iterable of (commit_url, {cve_id, cwe_id})."""
        out: list[dict] = []
        for url, meta in urls:
            out.extend(self.collect_commit(
                url, cve_id=meta.get("cve_id"), cwe_id=meta.get("cwe_id")))
        return out

    def _raw(self, owner: str, repo: str, sha: str, path: str) -> Optional[str]:
        if not path:
            return None
        txt = self.http.get_text(_RAW.format(owner=owner, repo=repo, sha=sha, path=path))
        if txt is None or len(txt) > _MAX_FILE_BYTES:
            return None
        return txt
