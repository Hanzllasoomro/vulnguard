"""VulnGuard — Graph-Based Vulnerability Semantic Intelligence &
Verified Patch Remediation Engine.

A phased FYP platform:

  * Phase 1  data layer      — ingest CVEfixes dumps + live GitHub/NVD/OSV feeds
  * Phase 2  ML layer        — multi-language parsing + trained vulnerability detector
  * Phase 3  API layer       — FastAPI service exposing detect / match / remediate
  * Phase 4  UI layer        — web dashboard, VS Code extension, desktop app

Heavy components from the proposal (Joern CPG, Neo4j, Qdrant, GNN, Docker
sandbox) sit behind clean interfaces so they can be swapped in without
touching callers. See ``docs/ARCHITECTURE.md``.
"""

__version__ = "0.1.0"
