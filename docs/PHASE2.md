# VulnGuard — Phase 2 Roadmap

Phase 1 (what ships today) is a fully working, CPU-only slice of the proposal. Phase 2 replaces
each lightweight component with its proposal-grade counterpart. Because every heavy component
was designed behind a clean interface (see [`ARCHITECTURE.md`](ARCHITECTURE.md)), each upgrade
is an *additive* change selected by an environment variable — not a rewrite.

Effort estimates are rough, for a single FYP developer, and assume the Phase-1 seams are
reused rather than replaced.

---

## Dependencies to add (install separately — heavy)

These are intentionally **not** in `requirements.txt` (kept CPU/laptop-friendly). Install into
the same venv when starting the relevant Phase-2 item:

```powershell
# GNN detector (CPU-only PyTorch)
.\.venv\Scripts\python.exe -m pip install torch --index-url https://download.pytorch.org/whl/cpu
.\.venv\Scripts\python.exe -m pip install torch-geometric

# LLM RAG patch synthesis
.\.venv\Scripts\python.exe -m pip install transformers

# Qdrant vector database client
.\.venv\Scripts\python.exe -m pip install qdrant-client

# Neo4j graph store client
.\.venv\Scripts\python.exe -m pip install neo4j

# PostgreSQL driver
.\.venv\Scripts\python.exe -m pip install psycopg2-binary
```

(Docker itself and Joern are external tools, installed outside pip.)

---

## 1. Joern CPG + Neo4j (code representation)

- **What:** replace tree-sitter function extraction with Joern-generated Code Property Graphs
  (AST + CFG + PDG) persisted in Neo4j, enabling true dataflow/semantic queries.
- **Plugs into:** `features/parser.py` (the code-representation layer). New graph features feed
  the ML layer instead of / alongside the current tokens + structural metrics.
- **Dependencies:** Joern (external CLI), `neo4j` (pip), a running Neo4j instance.
- **Effort:** Large — Joern install/automation, CPG export pipeline, Neo4j schema, and graph
  feature extraction.

## 2. GNN (GAT) via PyTorch Geometric (detection model)

- **What:** a Graph Attention Network over the CPG, replacing TF-IDF + LogisticRegression as
  the primary detector while keeping the CWE rule layer as a hybrid safety net.
- **Plugs into:** the `Detector` interface + `registry.py`. Implement `GNNDetector(Detector)`
  and `register_detector("gnn_gat", ...)`; select with `VULNGUARD_ACTIVE_DETECTOR=gnn_gat`. A
  commented placeholder for exactly this already exists in `registry.py`. No API/UI changes.
- **Dependencies:** `torch` (CPU wheel is fine for a prototype), `torch-geometric`; consumes CPGs
  from item 1.
- **Effort:** Large — graph batching, model definition, training loop, and evaluation harness.

## 3. Qdrant vector database (similarity search)

- **What:** replace the in-memory TF-IDF + cosine matcher with a Qdrant collection over learned
  (GNN or transformer) embeddings, for scalable nearest-known-CVE search.
- **Plugs into:** `matching/matcher.py` and `VULNGUARD_VECTOR_BACKEND` (`memory` → `qdrant`,
  with `VULNGUARD_QDRANT_URL`). The `query(code, language, top_k)` contract is unchanged.
- **Dependencies:** `qdrant-client`, a running Qdrant server.
- **Effort:** Medium — index build/upsert, query adapter, and an embedding source.

## 4. Docker compilation sandbox (verification gate)

- **What:** replace the tree-sitter syntactic gate with real build verification — compile the
  candidate patch (`make` / `mvn compile` / `pip install`) inside a disposable container and
  gate remediation on a clean build.
- **Plugs into:** the `Sandbox` interface + `VULNGUARD_SANDBOX_BACKEND` (`local` → `docker`).
  A `DockerSandbox` placeholder already exists in `remediation/sandbox.py`.
- **Dependencies:** Docker Engine (external); language toolchain images.
- **Effort:** Medium — container orchestration, per-language build recipes, timeouts, and
  resource limits.

## 5. LLM (StarCoder / CodeLlama) RAG patch synthesis (remediation)

- **What:** upgrade retrieval-based patch suggestion to retrieval-augmented generation — feed
  the vulnerable function, matched CVE fixes, and CWE advice into a code LLM to synthesise a
  concrete patch, then gate it through the Docker sandbox (item 4).
- **Plugs into:** `remediation/synthesizer.py`; reuses the matcher (retrieval) and sandbox
  (verification) seams.
- **Dependencies:** `transformers` (+ model weights; a hosted inference endpoint is a lighter
  alternative to local weights).
- **Effort:** Large — prompt/RAG assembly, generation, and the verify-repair loop.

## 6. PostgreSQL (storage)

- **What:** move from the SQLite file to PostgreSQL for concurrency and scale.
- **Plugs into:** `config.database_url` — set `VULNGUARD_DATABASE_URL=postgresql://…`. No code
  change; SQLAlchemy handles the dialect.
- **Dependencies:** `psycopg2-binary`, a running PostgreSQL instance.
- **Effort:** Small — provisioning + a one-time data migration.

## 7. CI/CD GitHub Action

- **What:** a GitHub Actions workflow that runs `pytest`, lints, and (optionally) trains a small
  model on push, plus a reusable action that scans a PR's changed files against the VulnGuard
  API and comments findings.
- **Plugs into:** the existing CLI (`train`, `detect`) and REST API (`/api/detect`).
- **Dependencies:** none new (GitHub-hosted runners); a token for API access if hitting a
  deployed backend.
- **Effort:** Small–Medium — workflow authoring and packaging the scan step.

---

## Suggested sequencing

1. **PostgreSQL** (small, unblocks scale) and **CI/CD** (small, guards regressions) first.
2. **Joern + Neo4j** (unlocks graph features) → **GNN** (consumes them).
3. **Qdrant** (scales matching) using embeddings from the GNN.
4. **Docker sandbox** → **LLM RAG synthesis** (synthesis needs the sandbox to verify output).
