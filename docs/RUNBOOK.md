# VulnGuard — Runbook

Step-by-step operational guide for setting up, running, feeding, and troubleshooting VulnGuard
on Windows. All commands assume PowerShell and the official venv at `.venv`.

> **Golden rule:** always use `.venv\Scripts\python.exe`. The default system `python` on this
> machine is msys2's build and lacks pip. From `backend/`, that path is `..\.venv\Scripts\python.exe`.

---

## 1. Environment setup

```powershell
# from the project root E:\hanzala\vulnguard

# (only if .venv is missing) create it from a python.org 3.12 install
# py -3.12 -m venv .venv

# install runtime deps + the backend package in editable mode
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install -e backend

# sanity check
.\.venv\Scripts\python.exe -c "import vulnguard; print(vulnguard.__version__)"
```

Optional: copy `.env.example` to `.env` and fill in tokens (see section 5 and the file itself).

---

## 2. CLI commands with example output

Run these from the `backend/` directory.

```powershell
cd backend
```

### initdb — create tables
```powershell
..\.venv\Scripts\python.exe -m vulnguard initdb
# → Database initialized.
```

### bootstrap — populate the database
```powershell
# synthetic seed only (fast, offline)
..\.venv\Scripts\python.exe -m vulnguard bootstrap

# seed + live OSV→GitHub collection
..\.venv\Scripts\python.exe -m vulnguard bootstrap --live

# seed + a downloaded CVEfixes dump
..\.venv\Scripts\python.exe -m vulnguard bootstrap --cvefixes-db E:\data\CVEfixes.db
# → {'seed': 240, 'live': 0, 'cvefixes': 0, 'total': 240}   (shape is indicative)
```

### seed / collect / load-cvefixes — individual loaders
```powershell
..\.venv\Scripts\python.exe -m vulnguard seed
# → Inserted 240 seed samples.

..\.venv\Scripts\python.exe -m vulnguard collect
# → Collecting live CVE fixes (rate-limited without a token)...
# → Inserted 37 live samples.

..\.venv\Scripts\python.exe -m vulnguard load-cvefixes --db E:\data\CVEfixes.db
# → Inserted 1512 CVEfixes samples.
```

### stats — dataset summary
```powershell
..\.venv\Scripts\python.exe -m vulnguard stats
# ┌───────────────┬───────────────────────────────┐
# │ total samples │ 240                           │
# │ vulnerable    │ 120                           │
# │ safe          │ 120                           │
# │ by language   │ {"c": 90, "python": 80, ...}  │
# │ by source     │ {"synthetic": 240}            │
# └───────────────┴───────────────────────────────┘
```

### train — train + evaluate the detector
```powershell
..\.venv\Scripts\python.exe -m vulnguard train
# → trains TF-IDF + structural → LogisticRegression, writes:
#     data/models/detector.joblib
#     data/models/metrics.json      (F1 / AUC etc. — indicative on mixed data)
```

### detect — run the detector on code
```powershell
..\.venv\Scripts\python.exe -m vulnguard detect --file ..\samples\vuln.c
# → {'is_vulnerable': True, 'score': 0.93, 'language': 'c',
#    'predicted_cwe': 'CWE-120', 'detector': 'tfidf_lr',
#    'signals': ['CWE-120: unbounded copy into fixed buffer', 'Dangerous API usage: strcpy'], ...}
```

### serve — run the API + dashboard
```powershell
..\.venv\Scripts\python.exe -m vulnguard serve --host 127.0.0.1 --port 8000
# or via uvicorn directly (recommended for --reload during development):
..\.venv\Scripts\python.exe -m uvicorn vulnguard.api.main:app --host 127.0.0.1 --port 8000
```
Open the dashboard at **http://127.0.0.1:8000/app/** and API docs at **http://127.0.0.1:8000/docs**.

---

## 3. Adding real data

### Live (OSV → GitHub)
`collect` / `bootstrap --live` auto-discover real CVE fix commits via OSV and fetch the
before/after functions from GitHub. Without a token you are rate-limited (see section 5).

### CVEfixes dump (from Zenodo)
1. Download the **`CVEfixes.db`** SQLite dump from the **CVEfixes dataset record on Zenodo**
   (the CVEfixes project publishes the prebuilt database there).
2. Load it:
   ```powershell
   ..\.venv\Scripts\python.exe -m vulnguard load-cvefixes --db E:\path\to\CVEfixes.db
   # optionally cap rows for a quick trial:
   ..\.venv\Scripts\python.exe -m vulnguard load-cvefixes --db E:\path\to\CVEfixes.db --limit 500
   ```

After adding data, retrain (section 4).

---

## 4. Retraining

Any time the dataset changes, retrain so the model and the matcher pick up the new samples:

```powershell
cd backend
..\.venv\Scripts\python.exe -m vulnguard train
```

This rewrites `data/models/detector.joblib` and `data/models/metrics.json`. The in-memory
matcher rebuilds itself from the DB on next use (or delete `data/models/matcher.joblib` to
force a rebuild). Restart `serve` to pick up the new artifacts.

---

## 5. Running tests

```powershell
cd backend
..\.venv\Scripts\python.exe -m pytest
# or verbose:
..\.venv\Scripts\python.exe -m pytest -v
```

Tests live under `backend/vulnguard/tests/`.

---

## 6. Troubleshooting

**Dashboard says the backend is offline / requests fail**
The FastAPI server is not running or is on a different port. Start it with `serve` (section 2)
and confirm `GET http://127.0.0.1:8000/api/health` returns `{"status":"ok"}`. Check the VS Code
extension's `vulnguard.apiUrl` and the desktop app point at the same host/port.

**`503 Model not trained yet. Run \`vulnguard train\`.`**
`/api/detect` returns 503 until `data/models/detector.joblib` exists. Run `bootstrap` then
`train`, then retry. `GET /api/health` shows `"model_ready": false` in this state.

**Windows console `cp1252` UnicodeEncodeError**
The default Windows console codepage (cp1252) can choke when printing non-ASCII characters
(CVE descriptions, box-drawing, etc.). Force UTF-8 for the session:
```powershell
$env:PYTHONUTF8 = "1"
chcp 65001    # optional: switch the console to UTF-8
```
Then re-run the command.

**GitHub API rate limits during `collect` / `--live`**
Unauthenticated GitHub requests are heavily rate-limited, so live collection returns few or
zero samples and may pause. Create a GitHub Personal Access Token (read-only / public scope is
enough) and set it before collecting:
```powershell
$env:VULNGUARD_GITHUB_TOKEN = "ghp_your_token_here"
..\.venv\Scripts\python.exe -m vulnguard collect
```
For NVD-based enrichment you can similarly set `VULNGUARD_NVD_API_KEY`. Persist these in `.env`
instead of the shell to avoid re-exporting each session.

**Nothing in `stats` / empty analytics**
You have not ingested data yet. Run `bootstrap` (synthetic seed always works offline), then
`stats` to confirm rows exist before training.
