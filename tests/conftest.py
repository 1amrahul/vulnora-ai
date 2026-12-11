"""Shared test fixtures.

Isolation: a temporary SQLite database, temporary artefact and report folders,
and no real DNS or network access.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="vulnora-tests-"))
os.environ["VULNORA_DATABASE_URL"] = f"sqlite:///{(_TMP / 'test.db').as_posix()}"
os.environ["VULNORA_ARTIFACT_DIR"] = str(_TMP / "artifacts")
os.environ["VULNORA_REPORT_DIR"] = str(_TMP / "reports")
os.environ["VULNORA_AI_MODE"] = "local"
os.environ["VULNORA_OLLAMA_MODEL"] = ""
os.environ["VULNORA_CLOUD_API_KEY"] = ""

import httpx  # noqa: E402
import pytest  # noqa: E402

from core.scope_manager import ScopeManager, ScopeRuleSpec  # noqa: E402

PUBLIC_IP = "93.184.216.34"


def public_resolver(_host: str) -> list[str]:
    return [PUBLIC_IP]


@pytest.fixture
def scope() -> ScopeManager:
    return ScopeManager(
        [
            ScopeRuleSpec("host", "example.com"),
            ScopeRuleSpec("url_prefix", "https://example.com/"),
        ],
        resolver=public_resolver,
    )


@pytest.fixture
def mock_client():
    """Build an httpx client from a handler function."""

    def build(handler) -> httpx.Client:
        return httpx.Client(
            transport=httpx.MockTransport(handler), follow_redirects=False, timeout=5.0
        )

    return build


@pytest.fixture(scope="session")
def api_client():
    from fastapi.testclient import TestClient

    from app.main import app
    from database.session import init_db

    init_db()
    with TestClient(app) as client:
        yield client
