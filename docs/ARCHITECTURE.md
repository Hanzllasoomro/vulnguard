# VulnGuard — Architecture

This document describes the internal design of the VulnGuard prototype and, crucially, the
**interfaces** that let each Phase-1 component be replaced by its proposal-grade Phase-2
counterpart without touching the rest of the system.

---

## Layered design

```
 ingestion/  ──►  db/ (SQLAlchemy)  ──►  features/  ──►  ml/  ──►  matching/ + remediation/  ──►  api/  ──►  UIs
```

1. **Ingestion** (`vulnguard/ingestion/`) — pulls vulnerability-fix data from three sources
   (synthetic seed, live OSV→GitHub, CVEfixes dump), untangles patches to function level
   (`untangle.py`), and persists them (`persist.py`) as `CodeSample` rows.
2. **Persistence** (`vulnguard/db/`) — SQLAlchemy 2.0 models over `DATABASE_URL` (SQLite now,
   PostgreSQL later). The schema mirrors CVEfixes' five-level granularity.
3. **Features / parse** (`vulnguard/features/`) — `parser.py` uses tree-sitter to extract
   functions from C/C++/Java/Python; `metrics.py` computes structural metrics and detects
   dangerous API usage.
4. **ML** (`vulnguard/ml/`) — `features.py` (TF-IDF + structural sklearn transformers),
   `train.py`, `detector.py` (the `Detector` interface + `SklearnDetector`), `cwe_rules.py`
   (high-precision CWE regex layer), and `registry.py` (the detector plug-point).
5. **Matching & remediation** (`vulnguard/matching/`, `vulnguard/remediation/`) — nearest-known-CVE
   search, retrieval-based patch synthesis, and a verification sandbox gate.
6. **API** (`vulnguard/api/`) — FastAPI app exposing REST endpoints, the `/docs` UI, and the
   mounted web dashboard at `/app`.
7. **UIs** — web dashboard (`frontend/`), VS Code extension (`ide/`), Tkinter desktop app
   (`desktop/`) — all thin REST clients.

---

## The four key interfaces (Phase-2 seams)

Everything heavy in the proposal is hidden behind one of these seams. Each is already wired so
a Phase-2 implementation can be dropped in and selected purely via an environment variable.

### 1. `Detector` + registry — swap the model

- **Contract:** `vulnguard/ml/detector.py` defines the abstract `Detector` with
  `predict(code, language) -> DetectionResult`. `SklearnDetector` is the Phase-1
  implementation (TF-IDF + structural → LogisticRegression, hybridised with the CWE rule layer).
- **Plug-point:** `vulnguard/ml/registry.py` maps a string key → detector factory. The active
  detector is chosen by `VULNGUARD_ACTIVE_DETECTOR` (default `tfidf_lr`).
- **Phase 2:** register a `GNNDetector` implementing the same `Detector` contract
  (`register_detector("gnn_gat", ...)`) — the API, dashboard, IDE and desktop clients need no
  changes. A commented placeholder for exactly this already exists in `registry.py`.

### 2. `VectorStore` / matcher — swap similarity search

- **Contract:** `vulnguard/matching/matcher.py` `CodeMatcher` with `query(code, language, top_k)`.
- **Phase 1:** in-memory TF-IDF + cosine over the vulnerable corpus, persisted to
  `data/models/matcher.joblib`.
- **Phase 2:** a Qdrant-backed matcher over learned embeddings, selected via
  `VULNGUARD_VECTOR_BACKEND` (default `memory`; `qdrant` with `VULNGUARD_QDRANT_URL` later).

### 3. `Sandbox` — swap patch verification

- **Contract:** `vulnguard/remediation/sandbox.py` abstract `Sandbox` with
  `verify(code, language) -> VerificationResult`.
- **Phase 1:** `LocalSyntaxSandbox` — a real tree-sitter *syntactic validity gate* (fails on
  ERROR/MISSING nodes). Backend key `local`.
- **Phase 2:** `DockerSandbox` (placeholder already present) runs real `make` / `mvn compile`
  / `pip install` builds. Selected via `VULNGUARD_SANDBOX_BACKEND` (default `local`).

### 4. `DATABASE_URL` — swap storage

- **Contract:** `config.py` `database_url`, consumed by `vulnguard/db/`.
- **Phase 1:** SQLite file under `data/`.
- **Phase 2:** set `VULNGUARD_DATABASE_URL=postgresql://...` — no code change; SQLAlchemy
  handles the dialect.

---

## Database schema

Defined in `vulnguard/db/models.py`. Mirrors CVEfixes' repository → CVE → commit → file →
method granularity, plus VulnGuard-specific tables.

| Table | Purpose |
|---|---|
| `repositories` | Source projects (url, owner, language, stars) |
| `cves` | Known CVEs (cwe_id, severity, cvss_score, published, source: nvd/osv/cvefixes) |
| `commits` | Fix commits linked to a repo and CVE (hash, author, message, num_files) |
| `file_changes` | Per-file diffs of a commit (old/new path, language, `code_before`/`code_after`) |
| `code_samples` | **The ML-facing table** — one labelled fragment per row (`label` 1=vulnerable / 0=safe, `language`, `granularity`, `cwe_id`, `source`, `split`) |
| `repair_patterns` | Mined "before → after" fix patterns (category: validation/memory/authz/…) |
| `detections` | A record of every detector run on user-submitted code (score, predicted_cwe, matched_cve, detector) |

`CodeSample` is what the detector trains on and what the matcher indexes; `Detection` is
written on each analysis request for the analytics dashboard.

---

## Data flow: a `/api/detect` request

```
client (dashboard / IDE / desktop / curl)
   │  POST /api/detect {code, language, detector?}
   ▼
api/main.py  ── 503 if model artifact missing ("Model not trained yet")
   │
   ▼
api/service.py :: analyze()
   │
   ├─► ml/registry.get_detector(key)         # active detector (default tfidf_lr)
   │      │
   │      ▼
   │   ml/detector.SklearnDetector.predict()
   │      ├─ features/metrics: structural metrics + dangerous-API signals
   │      ├─ TF-IDF + structural → LogisticRegression → ml_score
   │      └─ ml/cwe_rules.classify_cwe_rules(): high-precision regex hint
   │         score = max(ml_score, rule_confidence)   # hybrid: rules add recall
   │
   ├─► matching/matcher.query()              # nearest known CVE fix (cosine)
   ├─► remediation/synthesizer               # retrieval-based patch + CWE advice
   ├─► remediation/sandbox.verify()          # syntactic validity gate on candidate
   │
   └─► db: write a Detection row (feeds /api/analytics)
   ▼
DetectResponse  {is_vulnerable, score, predicted_cwe, cwe_confidence, detector,
                 metrics, signals, matches, remediation, verification}
```

The hybrid step is the design's core: a matched high-precision CWE rule is itself strong
evidence, so it **raises** the score (recall) while the ML model catches novel cases the rules
miss. The `metrics` dict records both `ml_score` and `cwe_source` (`rule`/`ml`) for
transparency.

---

## Phase 2 upgrade map

| Phase-1 prototype component | Interface it plugs into | Phase-2 proposal-grade replacement |
|---|---|---|
| SQLite (`DATABASE_URL` default) | `config.database_url` / `db/` | **PostgreSQL** (`VULNGUARD_DATABASE_URL=postgresql://…`) |
| In-memory TF-IDF matcher | `matching.CodeMatcher` / `VULNGUARD_VECTOR_BACKEND` | **Qdrant** vector database over learned embeddings |
| `SklearnDetector` (TF-IDF + LR + rules) | `Detector` + `registry` / `VULNGUARD_ACTIVE_DETECTOR` | **GNN (GAT)** via **PyTorch Geometric** |
| tree-sitter syntactic gate (`LocalSyntaxSandbox`) | `Sandbox` / `VULNGUARD_SANDBOX_BACKEND` | **Docker** compilation / build sandbox |
| Retrieval-based remediation | `remediation/synthesizer.py` | **LLM RAG** patch synthesis (StarCoder / CodeLlama) |
| tree-sitter function parse | `features/parser.py` | **Joern CPG** + **Neo4j** graph store |

See [`PHASE2.md`](PHASE2.md) for the concrete roadmap, effort estimates, and dependencies.
