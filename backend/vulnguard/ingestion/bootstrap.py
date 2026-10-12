"""Dataset bootstrap orchestrator.

Populates the database from every available source and guarantees a balanced,
trainable dataset:

  1. **Synthetic seed** (always) — balanced multi-language / multi-CWE base.
  2. **Live OSV→GitHub** (optional, network) — genuine real-world CVE fixes.
  3. **CVEfixes dump** (optional) — bulk real data from the Zenodo SQLite.
"""
from __future__ import annotations

from typing import Optional

from ..db import init_db
from .persist import upsert_samples, dataset_stats

# A default package set spanning our four languages' ecosystems for live pulls.
DEFAULT_LIVE_PACKAGES = [
    ("Django", "PyPI"), ("Flask", "PyPI"), ("PyYAML", "PyPI"),
    ("Jinja2", "PyPI"), ("numpy", "PyPI"), ("Pillow", "PyPI"),
    ("org.apache.tomcat:tomcat-catalina", "Maven"),
    ("com.fasterxml.jackson.core:jackson-databind", "Maven"),
]


def load_seed() -> int:
    from .seed_dataset import generate_seed_samples
    from .seed_dataset_extra import (
        generate_extra_seed_samples, generate_extra_benign_samples,
    )
    from .benign import generate_benign_samples
    n = upsert_samples(generate_seed_samples())
    n += upsert_samples(generate_benign_samples())
    n += upsert_samples(generate_extra_seed_samples())      # go/js/ts/php/ruby/c#
    n += upsert_samples(generate_extra_benign_samples())
    return n


def load_live(packages: Optional[list[tuple[str, str]]] = None,
              limit_per_pkg: int = 15, max_commits: int = 40) -> int:
    from .osv_collector import OSVCollector
    from .github_collector import GitHubCollector
    osv, gh = OSVCollector(), GitHubCollector()
    pairs = list(osv.iter_fix_commits(packages or DEFAULT_LIVE_PACKAGES, limit_per_pkg))
    samples: list[dict] = []
    for url, meta in pairs[:max_commits]:
        samples.extend(gh.collect_commit(
            url, cve_id=meta.get("cve_id"), cwe_id=meta.get("cwe_id")))
    return upsert_samples(samples)


def load_cvefixes(db_path: str, limit: Optional[int] = None) -> int:
    from .cvefixes_loader import load_cvefixes as _load
    return _load(db_path, limit)


def bootstrap(*, seed: bool = True, live: bool = False,
              cvefixes_db: Optional[str] = None,
              live_limit_per_pkg: int = 15, live_max_commits: int = 40) -> dict:
    init_db()
    report = {"seed": 0, "live": 0, "cvefixes": 0}
    if seed:
        report["seed"] = load_seed()
    if live:
        report["live"] = load_live(
            limit_per_pkg=live_limit_per_pkg, max_commits=live_max_commits)
    if cvefixes_db:
        report["cvefixes"] = load_cvefixes(cvefixes_db)
    report["stats"] = dataset_stats()
    return report
