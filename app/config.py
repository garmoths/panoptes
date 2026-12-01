"""Typed application settings — the single place that reads the environment.

Values come from process environment variables first, then from ``.env`` in the
project root (override the file with ``AEGIS_ENV_FILE``; set it to an empty string
to disable it, as the test-suite does). Every variable is optional: a missing API
key simply disables the integration that needs it.

Use ``get_settings()`` everywhere instead of ``os.getenv``. The instance is cached
and rebuilt only when ``os.environ`` changes, so tests and the local launcher can
adjust variables at runtime without stale values.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT_DIR / 'data'

CsvList = Annotated[list[str], NoDecode]

def _env_file() -> str | None:
    configured = os.environ.get('AEGIS_ENV_FILE')
    if configured is None:
        return str(ROOT_DIR / '.env')
    return configured or None

class Settings(BaseSettings):
    # env_ignore_empty: ``FOO=`` behaves like unset, so an empty FOO_KEYS falls back to FOO_KEY.
    model_config = SettingsConfigDict(extra='ignore', case_sensitive=False, env_file_encoding='utf-8', env_ignore_empty=True)

    # ── Application ───────────────────────────────────────────────────────
    demo_mode: bool = False
    cors_allow_origins: CsvList = ['http://localhost:8000', 'http://localhost:5173']
    log_level: str = 'INFO'
    log_format: str = Field('text', description='"text" for humans, "json" for log shippers')

    # ── Storage ───────────────────────────────────────────────────────────
    database_url: str = f'sqlite:///{DATA_DIR / "aegis.db"}'
    runtime_db_path: Path = DATA_DIR / 'runtime.db'
    pdf_output_dir: Path = DATA_DIR / 'reports'
    pdf_font_path: str = ''
    crawler_data_dir: Path = DATA_DIR / 'crawler'

    # ── Celery ────────────────────────────────────────────────────────────
    celery_broker_url: str = 'redis://127.0.0.1:6379/0'
    celery_result_backend: str = ''
    celery_timezone: str = 'Europe/Istanbul'

    # ── Account recovery mail (STARTTLS) ──────────────────────────────────
    smtp_host: str = ''
    smtp_port: int = 587
    smtp_from: str = ''
    smtp_user: str = ''
    smtp_password: str = ''

    # ── Scanner tuning ────────────────────────────────────────────────────
    aegis_chromium_path: str = ''

    # ── Discovery crawler (CertStream matcher) ────────────────────────────
    aegis_certstream_url: str = 'wss://certstream.calidog.io'
    aegis_certstream_rate: int = Field(20, ge=1)
    aegis_certstream_threshold: int = 40

    @field_validator('*', mode='before')
    @classmethod
    def _split_csv(cls, value: Any, info) -> Any:
        field = cls.model_fields[info.field_name]
        if field.annotation == list[str] and isinstance(value, str):
            return [item.strip() for item in value.replace('\n', ',').split(',') if item.strip()]
        return value

    @field_validator('database_url')
    @classmethod
    def _sqlite_only(cls, value: str) -> str:
        if not value.startswith('sqlite:///'):
            raise ValueError('DATABASE_URL must be a SQLite file URL, e.g. sqlite:///./data/aegis.db')
        return value

    @property
    def recovery_mail_enabled(self) -> bool:
        return bool(self.smtp_host and self.smtp_from)

    @property
    def result_backend(self) -> str:
        if self.celery_result_backend:
            return self.celery_result_backend
        if self.celery_broker_url.startswith(('amqp:', 'amqps:', 'memory:')):
            return 'rpc://'
        return 'redis://127.0.0.1:6379/1'

_cached: tuple[int, Settings] | None = None

def get_settings() -> Settings:
    """Return the current settings, rebuilding them only if the environment changed."""
    global _cached
    fingerprint = hash(frozenset(os.environ.items()))
    if _cached is None or _cached[0] != fingerprint:
        _cached = (fingerprint, Settings(_env_file=_env_file()))
    return _cached[1]
