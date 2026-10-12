"""Repository-scale scanning + SARIF export.

Scans a whole folder or a public GitHub repository (not just one snippet),
aggregates per-file / per-function findings, and can export them as SARIF 2.1.0
so results drop straight into GitHub code-scanning and other tools.
"""
from .repo_scanner import scan_directory, scan_files, ScanFinding, ScanResult
from .github_scanner import scan_github_repo, parse_repo_url
from .sarif import to_sarif

__all__ = [
    "scan_directory", "scan_files", "ScanFinding", "ScanResult",
    "scan_github_repo", "parse_repo_url", "to_sarif",
]
