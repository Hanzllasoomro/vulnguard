#!/bin/bash
# ── VulnGuard FastAPI startup script ─────────────────────────────────
# Runs on container start: seeds DB + trains model if needed, then starts uvicorn.
set -e

# Ensure Python finds the vulnguard package regardless of execution directory
export PYTHONPATH="/app/backend:${PYTHONPATH}"

echo "╔══════════════════════════════════════════════════╗"
echo "║       VulnGuard ML Backend — Starting...         ║"
echo "╚══════════════════════════════════════════════════╝"

cd /app

# 1. Bootstrap the database (seed data if empty)
echo "[startup] Bootstrapping database..."
python -m vulnguard bootstrap 2>&1 || echo "[startup] Bootstrap skipped (already populated)."

# 2. Train model if no model artifact exists
MODEL_PATH="${VULNGUARD_MODEL_PATH:-/app/data/models/detector.joblib}"
if [ ! -f "$MODEL_PATH" ]; then
    echo "[startup] No trained model found — training now..."
    python -m vulnguard train 2>&1
    echo "[startup] Model training complete."
else
    echo "[startup] Trained model found at $MODEL_PATH — skipping training."
fi

# 3. Show dataset stats
echo "[startup] Dataset stats:"
python -m vulnguard stats 2>&1 || true

# 4. Start the FastAPI server
echo "[startup] Launching uvicorn on ${VULNGUARD_API_HOST:-0.0.0.0}:${PORT:-8000}..."
exec python -m uvicorn vulnguard.api.main:app \
    --host "${VULNGUARD_API_HOST:-0.0.0.0}" \
    --port "${PORT:-8000}" \
    --workers "${VULNGUARD_WORKERS:-1}" \
    --log-level info
