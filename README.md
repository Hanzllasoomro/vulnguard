# VulnGuard

**Graph-Based Vulnerability Semantic Intelligence \& Verified Patch Remediation Engine**

VulnGuard is a Final Year Project (FYP) prototype that detects security vulnerabilities in
C / C++ / Java / Python source code, matches suspicious functions against a corpus of known
CVE fixes, and suggests **verified** remediation patches. It ingests real vulnerability-fix
data (OSV → GitHub, the CVEfixes dataset) alongside synthetic seed data, trains a hybrid
machine-learning + rule detector, and exposes everything through a REST API, a web dashboard,
a VS Code extension, and a desktop app.

> \\\\\\\\\\\\\\\*\\\\\\\\\\\\\\\*This is an FYP prototype that implements the project proposal in a \\\\\\\\\\\\\\\*phased\\\\\\\\\\\\\\\* way.\\\\\\\\\\\\\\\*\\\\\\\\\\\\\\\* Every
> heavy component from the proposal (Joern CPG, Neo4j, Qdrant, a GNN model, a Docker
> compilation sandbox, LLM patch synthesis) sits behind a clean interface so it can be swapped
> in for Phase 2 without rewriting the rest of the system. What ships today is a fully working,
> CPU-only, laptop-friendly slice of that architecture.

\---

## Why phased?

|Concern|What runs **now** (Phase 1)|What the interface is reserved for (Phase 2)|
|-|-|-|
|Code representation|tree-sitter multi-language function extraction + structural metrics|Joern Code Property Graphs stored in **Neo4j**|
|Detection model|scikit-learn TF-IDF + structural metrics → LogisticRegression, hybridised with a high-precision regex CWE rule layer|**GNN (GAT)** over the CPG via PyTorch Geometric|
|Similarity search|in-memory TF-IDF + cosine similarity matcher|**Qdrant** vector database over learned embeddings|
|Patch verification|tree-sitter syntactic validity gate|**Docker** compilation / build sandbox|
|Remediation|retrieval-based patch suggestion + curated CWE advice|**LLM (StarCoder / CodeLlama) RAG** patch synthesis|
|Storage|**SQLite** (`DATABASE\\\\\\\\\\\\\\\_URL` default)|**PostgreSQL**|

The seams that make these swaps clean are documented in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
and the full upgrade plan is in [`docs/PHASE2.md`](docs/PHASE2.md).

\---

## Architecture overview

```
        ┌──────────────────────────────────────────────────────────────────┐
        │  DATA INGESTION                                                    │
        │  synthetic seed  +  OSV→GitHub live collectors  +  CVEfixes dump   │
        └───────────────────────────────┬──────────────────────────────────┘
                                         │  labelled CodeSample rows (SQLite)
                                         ▼
        ┌──────────────────────────────────────────────────────────────────┐
        │  FEATURES / PARSE   tree-sitter function extraction +              │
        │                     structural metrics + dangerous-API detection  │
        └───────────────────────────────┬──────────────────────────────────┘
                                         ▼
        ┌──────────────────────────────────────────────────────────────────┐
        │  DETECTION (hybrid)   TF-IDF + structural → LogisticRegression     │
        │                       ⊕ high-precision CWE regex rule layer        │
        └───────────────────────────────┬──────────────────────────────────┘
                                         ▼
        ┌──────────────────────────────────────────────────────────────────┐
        │  MATCH + VERIFY   cosine similarity → nearest known CVE fix,       │
        │                   remediation synthesiser, syntactic verify gate   │
        └───────────────────────────────┬──────────────────────────────────┘
                                         ▼
        ┌──────────────────────────────────────────────────────────────────┐
        │  UIs   REST API + /docs · web dashboard (/app) · VS Code ext ·     │
        │        Tkinter desktop app                                         │
        └──────────────────────────────────────────────────────────────────┘
```

\---

## Run it on any PC (one command)

Copy the project folder to any machine and run the setup script. It rebuilds the Python
virtual environment from scratch (a copied `.venv` is **not** portable), installs everything,
seeds the data, trains the model, and builds the web app.

**Prerequisites:** [Python 3.10+](https://www.python.org/downloads/) (tick *Add to PATH*) and,
for the professional website, [Node.js 18+](https://nodejs.org/). Without Node you still get the
built-in dashboard.

**Windows (PowerShell):**

```powershell
.\\\\\\\\\\\\\\\\setup.ps1     # one-time install (creates .venv, installs, seeds, trains, builds web)
.\\\\\\\\\\\\\\\\start.ps1     # launches everything and opens the browser
```

**macOS / Linux:**

```bash
chmod +x setup.sh start.sh
./setup.sh
./start.sh
```

Then open **http://localhost:5000/** (the React site). Prefer the lightweight, Python-only
path? `./start.ps1 -ApiOnly` (or `./start.sh --api-only`) serves the built-in dashboard at
**http://127.0.0.1:8000/app/**.

<details><summary>Manual steps (if you prefer not to use the scripts)</summary>

```powershell
py -3 -m venv .venv                              # macOS/Linux: python3 -m venv .venv
.\\\\\\\\\\\\\\\\.venv\\\\\\\\\\\\\\\\Scripts\\\\\\\\\\\\\\\\python.exe -m pip install -r requirements.txt
.\\\\\\\\\\\\\\\\.venv\\\\\\\\\\\\\\\\Scripts\\\\\\\\\\\\\\\\python.exe -m pip install -e backend
.\\\\\\\\\\\\\\\\.venv\\\\\\\\\\\\\\\\Scripts\\\\\\\\\\\\\\\\python.exe -m vulnguard bootstrap   # add --live / --cvefixes-db for real data
.\\\\\\\\\\\\\\\\.venv\\\\\\\\\\\\\\\\Scripts\\\\\\\\\\\\\\\\python.exe -m vulnguard train
.\\\\\\\\\\\\\\\\.venv\\\\\\\\\\\\\\\\Scripts\\\\\\\\\\\\\\\\python.exe -m uvicorn vulnguard.api.main:app --port 8000
```

Use `.venv\\\\\\\\\\\\\\\\Scripts\\\\\\\\\\\\\\\\python.exe` on Windows or `.venv/bin/python` on macOS/Linux. All CLI
commands run as `python -m vulnguard <command>` from anywhere (the backend installs as a
package). See [`docs/RUNBOOK.md`](docs/RUNBOOK.md) for full detail.

</details>

\---

## The UIs

|UI|Location|How to launch|README|
|-|-|-|-|
|**React MERN app** (primary)|`web/`|React + Express + MongoDB in front of the FastAPI ML service — see `web/README.md`. Dev: `npm run dev` in `web/client` (:5173) + `npm start` in `web/server` (:5000).|`web/README.md`|
|**Web dashboard** (vanilla, fallback)|`frontend/`|Served by the backend at **/app** — open `http://127.0.0.1:8000/app/` after `serve`|(self-contained: `index.html`, `styles.css`, `app.js`)|
|**VS Code extension**|`ide/vulnguard-vscode/`|Open the folder in VS Code, press F5 to launch an Extension Host, then run **"VulnGuard: Scan Current File"** / **"VulnGuard: Scan Selection"**|`ide/vulnguard-vscode/`|
|**Desktop app**|`desktop/`|A standalone Tkinter client that calls the same REST API|`desktop/`|

**MERN architecture:** the Python **FastAPI service stays the ML brain**; the `web/` tier adds
**M**ongoDB (scan history), **E**xpress (gateway/proxy on :5000), **N**ode, and **R**eact (:5173).

```
 React (Vite :5173) ──/api──► Express gateway (:5000) ──► FastAPI ML (:8000)
                                    └──► MongoDB Atlas (scan history)
```

All clients are thin layers over the same FastAPI ML service, so they stay in sync with the model.

### Bigger real-data crawl

`python -m vulnguard crawl` pulls real CVE→fix commits across \~70 PyPI/Maven packages
(OSV → GitHub), persisting incrementally. Set `VULNGUARD\\\\\\\\\\\\\\\_GITHUB\\\\\\\\\\\\\\\_TOKEN` to lift the GitHub
rate limit from 60/hr to 5000/hr for a much larger harvest.

\---

## CLI commands

Run from `backend/` as `..\\\\\\\\\\\\\\\\.venv\\\\\\\\\\\\\\\\Scripts\\\\\\\\\\\\\\\\python.exe -m vulnguard <command>`.

|Command|Purpose|
|-|-|
|`initdb`|Create all database tables|
|`seed`|Load the synthetic seed dataset (Juliet-style)|
|`collect`|Live-collect real CVE fixes (OSV → GitHub); rate-limited without a token|
|`crawl \\\\\\\\\\\\\\\[--limit-per-pkg N] \\\\\\\\\\\\\\\[--max-commits N]`|Large incremental real-data crawl across \~70 packages (set `VULNGUARD\\\\\\\\\\\\\\\_GITHUB\\\\\\\\\\\\\\\_TOKEN` to go big)|
|`load-cvefixes --db PATH`|Bulk-load a CVEfixes SQLite dump (`CVEfixes.db`)|
|`bootstrap \\\\\\\\\\\\\\\[--live] \\\\\\\\\\\\\\\[--cvefixes-db PATH]`|Populate the DB from seed (+ optional live / CVEfixes)|
|`stats`|Show dataset statistics (totals, by label / language / source)|
|`train`|Train + evaluate the hybrid detector, write model artifacts|
|`detect --file X` (or `--code "..."`)|Run the detector on a file or code string|
|`serve`|Launch the FastAPI backend (dashboard + API)|

\---

## REST API

Base URL `http://127.0.0.1:8000`. Interactive docs at `/docs`.

|Method|Endpoint|Purpose|
|-|-|-|
|`POST`|`/api/detect`|Detect vulnerabilities — body `{code, language, detector?}`. Returns 503 until a model is trained.|
|`POST`|`/api/match`|Find nearest known CVE fixes — body `{code, language, top\\\\\\\\\\\\\\\_k}`|
|`GET`|`/api/health`|Liveness + model-ready flag + dataset summary|
|`GET`|`/api/stats`|Dataset stats, model metrics, available detectors|
|`GET`|`/api/analytics`|Aggregate charts (CWE / language / source distribution, recent detections)|
|`GET`|`/api/cwe-catalog`|Curated CWE remediation advice|

\---

## Data sources

* **Synthetic seed** — always available; synthetic Juliet-style vulnerable/safe pairs loaded by
`seed` / `bootstrap`. Rows are labelled `source = "synthetic"`/`"sample"` and are clearly
distinguishable from real data.
* **Live OSV → GitHub collectors** — `collect` (or `bootstrap --live`) auto-discovers real CVE
fix commits via OSV and pulls the before/after function pairs from GitHub. Rate-limited
without a token; set `VULNGUARD\\\\\\\\\\\\\\\_GITHUB\\\\\\\\\\\\\\\_TOKEN` to raise limits.
* **CVEfixes dump** — download the `CVEfixes.db` SQLite dataset from the CVEfixes Zenodo record
and load it with `load-cvefixes --db PATH` (or `bootstrap --cvefixes-db PATH`).

\---

## Results \& metrics caveat

On a **mixed synthetic + real** dataset the hybrid detector reports roughly **F1 ≈ 0.87,
AUC ≈ 0.89**. These are **indicative figures on a mixed synthetic+real dataset — not
production benchmarks**; they depend heavily on which real data has been ingested and on the
synthetic/real ratio.

### Academic-honesty note

* Synthetic data is **clearly labelled** (`source` column) and never presented as real-world
ground truth.
* CWE labelling is a deliberate **hybrid design**: a high-precision regex rule layer
(CWE-89/78/120/22/476/416/190/798/502/79) is combined with the ML model — the rules raise
recall/precision on well-understood classes while the ML model generalises to novel cases.
This design choice, and its limits, are stated openly rather than hidden behind a single
headline accuracy number.

\---

## Project structure

```
vulnguard/
├── backend/
│   └── vulnguard/                 # the whole engine (Python package)
│       ├── config.py              # pydantic-settings; env prefix VULNGUARD\\\\\\\\\\\\\\\_
│       ├── cli.py, \\\\\\\\\\\\\\\_\\\\\\\\\\\\\\\_main\\\\\\\\\\\\\\\_\\\\\\\\\\\\\\\_.py    # typer CLI
│       ├── db/                    # SQLAlchemy 2.0 models + session
│       ├── features/              # parser.py (tree-sitter), metrics.py
│       ├── ingestion/             # http, persist, untangle, collectors, loaders, seed
│       ├── ml/                    # features, train, detector, cwe\\\\\\\\\\\\\\\_rules, registry
│       ├── matching/              # matcher.py (TF-IDF + cosine; Qdrant later)
│       ├── remediation/           # synthesizer.py, sandbox.py (verify gate)
│       ├── api/                   # main.py (FastAPI), service.py, schemas.py
│       └── tests/                 # pytest
├── frontend/                      # web dashboard (index.html, styles.css, app.js) → /app
├── ide/vulnguard-vscode/          # VS Code extension
├── desktop/                       # Tkinter desktop app
├── data/                          # SQLite db + trained model artifacts
├── docs/                          # ARCHITECTURE.md, RUNBOOK.md, PHASE2.md
├── requirements.txt
├── .env.example
└── README.md
```

\---

## License / FYP note

This repository is a **Final Year Project (FYP)** prototype produced for academic assessment.
It implements the accompanying project proposal in a phased manner (see `docs/PHASE2.md`).
It is intended for research and educational use; it is not a production security product and
its metrics are indicative only.

