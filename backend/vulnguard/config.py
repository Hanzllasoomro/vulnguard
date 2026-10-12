"""Central configuration.

Values come from environment variables (or a local ``.env``) so the same code
runs on this laptop (SQLite, in-memory vector store) and, later, on a server
(PostgreSQL, Neo4j, Qdrant) with no code changes — only env changes.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Repo layout anchors -------------------------------------------------------
BACKEND_DIR = Path(__file__).resolve().parent.parent          # .../backend
PROJECT_ROOT = BACKEND_DIR.parent                             # .../vulnguard
DATA_DIR = PROJECT_ROOT / "data"
MODELS_DIR = DATA_DIR / "models"
DATA_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR.mkdir(parents=True, exist_ok=True)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VULNGUARD_",
        env_file=str(PROJECT_ROOT / ".env"),
        extra="ignore",
    )

    # --- Persistence ------------------------------------------------------
    # SQLite by default; set VULNGUARD_DATABASE_URL to a postgresql:// URL later.
    database_url: str = Field(
        default=f"sqlite:///{(DATA_DIR / 'vulnguard.db').as_posix()}"
    )

    # --- Ingestion --------------------------------------------------------
    github_token: str | None = Field(default=None)
    nvd_api_key: str | None = Field(default=None)
    http_timeout: int = Field(default=30)
    user_agent: str = Field(default="VulnGuard/0.1 (+FYP research crawler)")

    # --- ML ---------------------------------------------------------------
    active_detector: str = Field(default="tfidf_lr")  # registry key
    model_path: str = Field(default=str(MODELS_DIR / "detector.joblib"))

    # --- Matching (vector store) -----------------------------------------
    # "memory" now; "qdrant" in phase 2.
    vector_backend: str = Field(default="memory")
    qdrant_url: str | None = Field(default=None)

    # --- Remediation ------------------------------------------------------
    # "local" now (no execution); "docker" in phase 2.
    sandbox_backend: str = Field(default="local")

    # --- API --------------------------------------------------------------
    api_host: str = Field(default="127.0.0.1")
    api_port: int = Field(default_factory=lambda: int(os.environ.get("PORT", 8000)))
    cors_origins: str = Field(default="*")


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
