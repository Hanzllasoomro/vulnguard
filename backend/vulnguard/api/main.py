"""FastAPI application — VulnGuard backend."""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from .. import __version__
from ..config import settings, MODELS_DIR, PROJECT_ROOT
from ..db import init_db
from ..ml.registry import available_detectors
from . import schemas
from .service import analyze, find_matches

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="VulnGuard API",
    version=__version__,
    description="Graph-Based Vulnerability Semantic Intelligence & Verified Patch Remediation Engine",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.cors_origins.split(",")] or ["*"],
    allow_methods=["*"], allow_headers=["*"],
)


def _model_metrics() -> Optional[dict]:
    p = MODELS_DIR / "metrics.json"
    if p.exists():
        try:
            return json.loads(p.read_text())
        except Exception:
            return None
    return None


@app.get("/api/health")
def health():
    from ..ingestion.persist import dataset_stats
    model_ready = Path(settings.model_path).exists()
    return {"status": "ok", "version": __version__,
            "model_ready": model_ready, "dataset": dataset_stats()}


@app.post("/api/detect", response_model=schemas.DetectResponse)
def detect(req: schemas.DetectRequest):
    if not Path(settings.model_path).exists():
        raise HTTPException(503, "Model not trained yet. Run `vulnguard train`.")
    try:
        return analyze(req.code, req.language, detector=req.detector)
    except KeyError as e:
        raise HTTPException(400, str(e))


@app.post("/api/match", response_model=schemas.MatchResponse)
def match(req: schemas.MatchRequest):
    return {"matches": find_matches(req.code, req.language, req.top_k)}


@app.post("/api/detect-language", response_model=schemas.LangDetectResponse)
def detect_language_endpoint(req: schemas.LangDetectRequest):
    from ..features.langdetect import detect_language_from_content
    g = detect_language_from_content(req.code)
    return {"language": g.language, "confidence": g.confidence, "scores": g.scores}


@app.post("/api/fix", response_model=schemas.FixResponse)
def fix_endpoint(req: schemas.FixRequest):
    """Generate a fixed version of the submitted code."""
    from ..features.parser import SUPPORTED_LANGUAGES
    from ..features.langdetect import detect_language_from_content
    from ..ml.cwe_rules import classify_cwe_rules
    from ..remediation import generate_fix

    language = (req.language or "auto").lower()
    if language not in SUPPORTED_LANGUAGES:
        language = detect_language_from_content(req.code).language or "python"
    cwe = req.cwe
    if not cwe:
        hint = classify_cwe_rules(req.code, language)
        cwe = hint.cwe if hint else None
    result = generate_fix(req.code, language, cwe).to_dict()
    result["cwe"] = cwe
    result["language"] = language
    return result


@app.get("/api/stats", response_model=schemas.StatsResponse)
def stats():
    from ..ingestion.persist import dataset_stats
    return {"dataset": dataset_stats(), "model": _model_metrics(),
            "detectors": available_detectors()}


@app.post("/api/scan-github")
def scan_github(req: schemas.ScanGithubRequest):
    """Scan a public GitHub repository and return findings + SARIF."""
    from ..scanning import scan_github_repo, to_sarif
    try:
        result = scan_github_repo(req.repo_url, max_files=req.max_files)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(502, f"Scan failed: {e}")
    payload = result.to_dict()
    payload["sarif"] = to_sarif(payload)
    return payload


@app.get("/api/analytics")
def analytics():
    """Aggregate analytics for the dashboard charts."""
    from sqlalchemy import func, select
    from ..db import get_session
    from ..db.models import CodeSample, Detection
    with get_session() as s:
        by_cwe = dict(s.execute(
            select(CodeSample.cwe_id, func.count()).where(CodeSample.cwe_id.isnot(None))
            .group_by(CodeSample.cwe_id).order_by(func.count().desc())
        ).all())
        by_lang = dict(s.execute(
            select(CodeSample.language, func.count()).group_by(CodeSample.language)
        ).all())
        by_source = dict(s.execute(
            select(CodeSample.source, func.count()).group_by(CodeSample.source)
        ).all())
        recent = s.execute(
            select(Detection.created_at, Detection.language, Detection.is_vulnerable,
                   Detection.score, Detection.predicted_cwe)
            .order_by(Detection.created_at.desc()).limit(15)
        ).all()
    return {
        "cwe_distribution": by_cwe,
        "language_distribution": by_lang,
        "source_distribution": by_source,
        "recent_detections": [
            {"time": str(r[0]), "language": r[1], "is_vulnerable": r[2],
             "score": r[3], "predicted_cwe": r[4]} for r in recent
        ],
    }


@app.get("/api/cwe-catalog")
def cwe_catalog():
    from ..remediation import CWE_ADVICE
    return CWE_ADVICE


@app.get("/api/history")
def history(limit: int = Query(default=25, ge=1, le=200)):
    """Retrieve recent scan history directly from the Python SQLite/PostgreSQL database."""
    from sqlalchemy import select
    from ..db import get_session
    from ..db.models import Detection
    with get_session() as s:
        rows = s.execute(
            select(
                Detection.id, Detection.created_at, Detection.language,
                Detection.is_vulnerable, Detection.score,
                Detection.predicted_cwe, Detection.matched_cve
            )
            .order_by(Detection.created_at.desc())
            .limit(limit)
        ).all()
    return [
        {
            "_id": str(r[0]),
            "time": r[1].isoformat() if hasattr(r[1], "isoformat") else str(r[1]),
            "language": r[2],
            "is_vulnerable": r[3],
            "score": r[4],
            "predicted_cwe": r[5],
            "matched_cve": r[6],
        }
        for r in rows
    ]


@app.get("/")
def index():
    """Redirect to the dashboard if the frontend is present, else API info."""
    if (PROJECT_ROOT / "frontend" / "index.html").exists():
        return RedirectResponse("/app/")
    return HTMLResponse(
        "<html><body style='font-family:sans-serif;padding:2rem'>"
        "<h2>VulnGuard API</h2><p>Backend running. See <a href='/docs'>/docs</a>.</p></body></html>"
    )


# Serve the web dashboard (frontend/) at /app.
_frontend = PROJECT_ROOT / "frontend"
if _frontend.exists():
    app.mount("/app", StaticFiles(directory=str(_frontend), html=True), name="dashboard")
