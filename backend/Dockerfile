# ── VulnGuard FastAPI ML Backend ─────────────────────────────────────
# Build context: repo root (.)
# Usage: docker build -f backend/Dockerfile .
# ─────────────────────────────────────────────────────────────────────

# ── Stage 1: Builder (compiles C dependencies) ───────────────────────
FROM python:3.11-slim AS builder

WORKDIR /build

# System dependencies for compiling tree-sitter grammars & C extensions
RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc g++ make && \
    rm -rf /var/lib/apt/lists/*

# Install all Python dependencies into /install
COPY requirements.txt ./
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt


# ── Stage 2: Runner ──────────────────────────────────────────────────
FROM python:3.11-slim AS runner

LABEL maintainer="VulnGuard FYP"
LABEL description="VulnGuard FastAPI ML backend"

WORKDIR /app

# Copy pre-installed Python dependencies from builder
COPY --from=builder /install /usr/local

# Copy backend source code and install it cleanly
COPY backend/ /app/backend/
RUN pip install --no-cache-dir /app/backend

# Copy other application directories
COPY requirements.txt /app/
COPY frontend/ /app/frontend/

# Create data directories for SQLite database and ML models
RUN mkdir -p /app/data/models /app/data/raw /app/data/processed /app/data/sample

# Copy and setup startup script (strip Windows CRLF if present)
COPY backend/start.sh /app/start.sh
RUN sed -i 's/\r$//' /app/start.sh && chmod +x /app/start.sh

# Environment configuration
ENV PYTHONPATH="/app/backend:${PYTHONPATH}"
ENV VULNGUARD_API_HOST=0.0.0.0
ENV VULNGUARD_API_PORT=8000
ENV VULNGUARD_CORS_ORIGINS=*
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/health')" || exit 1

CMD ["/bin/bash", "/app/start.sh"]
