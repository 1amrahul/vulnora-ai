"""Application configuration.

All runtime settings come from environment variables with the ``VULNORA_``
prefix, or from a ``.env`` file in the project root. Values shown here are
safe local-first defaults.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_prefix="VULNORA_",
        extra="ignore",
    )

    # Application
    app_name: str = "Vulnora-AI"
    environment: str = "development"
    api_host: str = "127.0.0.1"
    api_port: int = 8000

    # Security: auth is off by default for the local lab. Turn it on before
    # the API is reachable from anyone else.
    auth_enabled: bool = False
    auth_secret: str = "dev-secret-change-me"
    admin_username: str = "admin"
    admin_password: str = "admin123"
    token_ttl_seconds: int = 12 * 3600
    approval_ttl_hours: int = 24
    login_max_attempts: int = 5  # failed tries per IP+username in the window
    login_window_seconds: int = 15 * 60
    # CORS: empty means same-origin only (the dashboard proxies via server-side
    # calls). Comma-separated origins to allow, for example a hosted dashboard.
    cors_allow_origins: str = ""
    api_request_id_header: str = "X-Request-ID"

    # Active tests (require an approved Approval row AND this flag)
    active_tests_enabled: bool = False
    active_test_timeout_seconds: float = 10.0

    # Browser crawl (Playwright)
    browser_crawl_enabled: bool = True
    browser_timeout_seconds: float = 20.0

    # Scheduler (in-process thread, checked every minute)
    scheduler_enabled: bool = True

    # Data layer
    database_url: str = f"sqlite:///{(DATA_DIR / 'vulnora.db').as_posix()}"
    artifact_dir: Path = DATA_DIR / "artifacts"
    # Run Alembic migrations on startup instead of create_all. Set true for
    # production so schema changes are versioned. Default false keeps the
    # local lab zero-setup (create_all + auto-add missing columns).
    run_migrations_on_startup: bool = False

    # Crawler safety limits
    request_timeout_seconds: float = 10.0
    max_redirects: int = 5
    max_response_bytes: int = 2_000_000
    max_asset_bytes: int = 5_000_000
    max_crawl_depth: int = 3
    max_pages_per_job: int = 200
    max_assets_per_job: int = 300
    requests_per_second: float = 2.0
    max_concurrency: int = 2
    user_agent: str = "Vulnora-AI/0.3 (authorized assessment)"
    allow_private_networks: bool = False

    # AI providers
    ai_mode: str = "local"  # local | cloud | hybrid
    ollama_host: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.1"
    cloud_base_url: str = ""
    cloud_api_key: str = ""
    cloud_model: str = ""
    ai_timeout_seconds: float = 60.0
    ai_max_tokens: int = 1200
    ai_redact_before_cloud: bool = True

    # Reporting
    report_dir: Path = DATA_DIR / "reports"

    enabled_check_categories: list[str] = Field(
        default_factory=lambda: ["web", "traffic", "javascript"]
    )

    def ensure_directories(self) -> None:
        self.artifact_dir.mkdir(parents=True, exist_ok=True)
        self.report_dir.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_directories()
    return settings
