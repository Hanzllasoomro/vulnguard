"""Test fixtures.

Runs the whole suite against an ISOLATED temporary SQLite DB and model path so
it never touches the developer's real data. Env vars are set BEFORE any
``vulnguard`` import so ``config.Settings`` picks them up.
"""
import os
import tempfile
import pathlib

_TMP = tempfile.mkdtemp(prefix="vulnguard_test_")
os.environ["VULNGUARD_DATABASE_URL"] = f"sqlite:///{pathlib.Path(_TMP, 'test.db').as_posix()}"
os.environ["VULNGUARD_MODEL_PATH"] = str(pathlib.Path(_TMP, "detector.joblib"))

import pytest  # noqa: E402


@pytest.fixture(scope="session")
def trained():
    """Seed the temp DB and train a model once for the whole session."""
    from vulnguard.db import init_db
    from vulnguard.ingestion.bootstrap import load_seed
    from vulnguard.ml.train import train
    init_db()
    load_seed()
    metrics = train(report=False)
    return metrics


@pytest.fixture(scope="session")
def detector(trained):
    from vulnguard.ml.detector import load_detector
    return load_detector()


@pytest.fixture(scope="session")
def matcher(trained):
    from vulnguard.matching import get_matcher
    return get_matcher(rebuild=True)


@pytest.fixture(scope="session")
def client(trained):
    from fastapi.testclient import TestClient
    from vulnguard.api.main import app
    return TestClient(app)
