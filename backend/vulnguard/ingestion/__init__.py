"""Data ingestion layer.

Two ingestion paths, both requested for this project:

  * **CVEfixes dump loader** (`cvefixes_loader`) — bulk-load the pre-built
    CVEfixes SQLite database (downloaded from Zenodo) into VulnGuard's schema.
  * **Live collectors** (`osv_collector`, `nvd_collector`, `github_collector`)
    — pull fresh CVE→fix-commit data directly from public feeds.

`bootstrap.py` orchestrates them and guarantees a trainable dataset even
offline by augmenting with a curated benchmark seed.
"""
from .http import HttpClient
from .persist import upsert_samples, dataset_stats

__all__ = ["HttpClient", "upsert_samples", "dataset_stats"]
