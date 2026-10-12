# VulnGuard — Deployment Guide

> **Stack:** React (Vercel CDN) ➔ Python FastAPI ML & Relational DB (Railway)

---

## 🔍 Database Architecture Explained

In VulnGuard, **your core database is 100% in Python (FastAPI + SQLAlchemy)**.

| Database | Managed By | Engine | What It Stores | Is it Required? |
|---|---|---|---|---|
| **Primary DB** | **Python (FastAPI / SQLAlchemy)** | **SQLite** (default) or **PostgreSQL** (Railway add-on) | Code samples, CVEs, commits, repositories, fix patterns, ML model metadata, and scan history | **YES (Core)** |
| **Optional DB** | Node.js (Express Gateway) | MongoDB Atlas | Duplicate scan history in the Express layer (only if using MERN gateway) | **NO (Optional)** |

### Two Deployment Pathways Available:

1. **Option A: 2-Tier Architecture (Recommended & Easiest)**
   - **Frontend:** React (Vercel CDN)
   - **Backend & Database:** FastAPI + SQLite/PostgreSQL (Railway)
   - *No Express.js needed! No MongoDB needed!* FastAPI handles everything natively, including scan history via `/api/history`.
2. **Option B: 3-Tier MERN Architecture**
   - React (Vercel) ➔ Express Gateway (Railway) ➔ FastAPI ML (Railway) + MongoDB Atlas.
   - Kept for academic scenarios where an Express proxy and MongoDB persistence are specifically requested.

---

## 🏛️ Architecture Diagrams

### Option A: Clean 2-Tier (Recommended)
```
┌──────────────────┐    /api/* rewrite     ┌────────────────────────┐
│   Vercel (CDN)   │ ────────────────────► │    Railway             │
│   React SPA      │                       │  FastAPI ML & DB       │
│   :443 (HTTPS)   │                       │  (Python + SQLAlchemy) │
└──────────────────┘                       │                        │
                                           │  • SQLite (default)    │
                                           │    OR PostgreSQL       │
                                           │  • Trained ML Model    │
                                           │  • Native History API  │
                                           └────────────────────────┘
```

### Option B: 3-Tier with Express & MongoDB
```
┌──────────────────┐    /api/* rewrite     ┌──────────────────┐   private net   ┌──────────────────┐
│   Vercel (CDN)   │ ────────────────────► │    Railway       │ ──────────────► │    Railway       │
│   React SPA      │                       │  Express Gateway │                 │  FastAPI ML      │
└──────────────────┘                       │   (Node.js)      │                 │  (Python + SQL)  │
                                           └────────┬─────────┘                 └──────────────────┘
                                                    │
                                                    ▼
                                           🍃 MongoDB Atlas
                                           (optional scan log)
```

---

## 📋 Prerequisites

- [GitHub account](https://github.com) (repo pushed)
- [Railway account](https://railway.app) (free trial: $5 credit)
- [Vercel account](https://vercel.com) (free Hobby tier)
- *(Optional - only for Option B)* [MongoDB Atlas account](https://mongodb.com/atlas)

---

## 🚀 Step-by-Step Deployment (Option A: Recommended)

### 1. Push to GitHub

```bash
cd vulnguard
git add .
git commit -m "Update deployment files with native Python database"
git push origin main
```

### 2. Deploy Python FastAPI ML Backend on Railway

1. Go to [Railway](https://railway.app) → **New Project** → **Deploy from GitHub Repo**
2. Select your `vulnguard` repository.
3. Railway detects `railway.toml` and starts building the Docker container from `backend/Dockerfile`.
4. Go to **Settings** → **Networking** → **Generate Domain** (e.g. `https://fastapi-production-xxxx.up.railway.app`).
5. **Attach a Persistent Volume** (critical for preserving the SQLite database & ML model across redeploys):
   - Go to the service's **Volumes** tab → **New Volume**.
   - Set Mount Path: `/app/data`
6. Set **Environment Variables** in the Railway dashboard:

| Variable | Value | Notes |
|---|---|---|
| `VULNGUARD_API_HOST` | `0.0.0.0` | Binds to all interfaces |
| `VULNGUARD_DATABASE_URL` | `sqlite:////app/data/vulnguard.db` | Stored on the persistent volume |
| `VULNGUARD_CORS_ORIGINS` | `*` (or your Vercel URL) | Allows cross-origin requests |
| `VULNGUARD_GITHUB_TOKEN` | *(optional)* `ghp_...` | For live GitHub CVE collection |

> **Startup note:** On first run, `backend/start.sh` automatically seeds the database (`vulnguard bootstrap`) and trains the model (`vulnguard train`). This takes ~2-4 minutes. Once done, the health check `/api/health` turns green.

---

### 3. (Optional Upgrade) Switch Python DB to PostgreSQL on Railway

If you prefer PostgreSQL over SQLite for your Python backend:
1. In the Railway dashboard: click **New Service** → **Database** → **PostgreSQL**.
2. Railway creates a managed PostgreSQL instance and exposes a connection URL.
3. In your FastAPI service, update `VULNGUARD_DATABASE_URL` to:
   ```
   ${{Postgres.DATABASE_URL}}
   ```
4. `psycopg2-binary` is already included in `requirements.txt`. SQLAlchemy connects automatically and creates the relational tables on startup (`init_db()`).

---

### 4. Deploy React Frontend on Vercel

1. Go to [Vercel](https://vercel.com) → **Add New...** → **Project** → Import your `vulnguard` repo.
2. In the project setup screen, configure:
   - **Root Directory:** click Edit and select `web/client`
   - **Framework Preset:** `Vite` (auto-detected)
   - **Build Command:** `npm run build`
   - **Output Directory:** `dist`
3. Add **Environment Variable**:

| Variable | Value | Notes |
|---|---|---|
| `GATEWAY_URL` | `https://fastapi-production-xxxx.up.railway.app` | Your Railway FastAPI URL from Step 2 |

4. Click **Deploy**.
   - `web/client/vercel.json` automatically rewrites all `/api/*` frontend calls to your Railway FastAPI backend.
   - All endpoints (`/api/detect`, `/api/match`, `/api/fix`, `/api/stats`, `/api/analytics`, `/api/history`) are served directly by Python!

---

## 🛠️ Step-by-Step for Option B (With Express Gateway & MongoDB)

If your FYP rubric requires an Express gateway and MongoDB:

1. **Deploy FastAPI** as described in Step 2 above.
2. **Deploy Express Gateway on Railway:**
   - Click **New Service** → **GitHub Repo** → select `vulnguard`.
   - Settings: Root Directory `web/server`, Start command `node server.js`.
   - Variables:
     - `FASTAPI_URL`: `http://fastapi-ml.railway.internal:8000` (private network)
     - `MONGODB_URI`: `mongodb+srv://user:pass@cluster.mongodb.net/?retryWrites=true&w=majority` (from MongoDB Atlas)
3. **Deploy React on Vercel:**
   - Set `GATEWAY_URL` to your Express Gateway URL instead of FastAPI.

---

## 🧪 Testing Locally (Docker Compose)

You can run the entire system on your laptop using Docker:

```bash
# Start FastAPI (Python + SQLite) and Express Gateway:
docker compose up --build

# Or run with the React dev server too:
docker compose --profile dev up --build
```

Endpoints available:
- **FastAPI Backend (Direct):** http://localhost:8000/docs
- **Gateway:** http://localhost:5000
- **Healthcheck:** http://localhost:8000/api/health

---

## 📁 Deployment Configuration Files Summary

| File | Role |
|---|---|
| [`backend/Dockerfile`](file:///h:/University/FYP/vulnguard/backend/Dockerfile) | Multi-stage Python 3.11 image with gcc/tree-sitter support |
| [`backend/start.sh`](file:///h:/University/FYP/vulnguard/backend/start.sh) | Container startup script: auto-bootstraps DB, trains model, starts uvicorn |
| [`web/client/vercel.json`](file:///h:/University/FYP/vulnguard/web/client/vercel.json) | Vercel config: routes `/api/*` to Railway backend URL |
| [`docker-compose.yml`](file:///h:/University/FYP/vulnguard/docker-compose.yml) | Orchestrates FastAPI, Gateway, and Client containers locally |
| [`.github/workflows/deploy.yml`](file:///h:/University/FYP/vulnguard/.github/workflows/deploy.yml) | GitHub Actions CI/CD pipeline (pytest, build, deploy) |
| [`railway.toml`](file:///h:/University/FYP/vulnguard/railway.toml) | Railway service config for FastAPI |
| [`.env.production`](file:///h:/University/FYP/vulnguard/.env.production) | Production environment variable documentation |
| [`requirements.txt`](file:///h:/University/FYP/vulnguard/requirements.txt) | Python dependencies including `SQLAlchemy` and `psycopg2-binary` |

---

## ❓ Frequently Asked Questions

### Q: Why was MongoDB mentioned previously?
The `web/server/server.js` file is an Express gateway that contains an optional MongoDB snippet for logging scans. However, **VulnGuard's actual dataset, vulnerability intelligence, code samples, ML models, and analytics are entirely in Python (SQLAlchemy with SQLite or PostgreSQL)**.

### Q: Can I completely skip MongoDB?
**Yes.** We added native `/api/history` support directly to FastAPI in `backend/vulnguard/api/main.py`. The Python backend now handles 100% of the project's data without needing MongoDB or Node.js.

### Q: How do I make sure my trained model and database aren't lost on Railway restart?
Mount a **Railway Volume** at `/app/data`. This gives persistent disk storage to SQLite and the `detector.joblib` model file.
