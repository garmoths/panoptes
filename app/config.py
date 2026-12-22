"""Typed application settings — the single place that reads the environment.

Values come from process environment variables first, then from ``.env`` in the
project root (override the file with ``PANOPTES_ENV_FILE``, legacy ``AEGIS_ENV_FILE``; set it to an empty string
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

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT_DIR / 'data'

CsvList = Annotated[list[str], NoDecode]

def _env_file() -> str | None:
    configured = os.environ.get('PANOPTES_ENV_FILE', os.environ.get('AEGIS_ENV_FILE'))
    if configured is None:
        return str(ROOT_DIR / '.env')
    return configured or None

def _default_db() -> Path:
    """data/panoptes.db; keeps using a pre-rename data/aegis.db if that is the only one present."""
    new, legacy = DATA_DIR / 'panoptes.db', DATA_DIR / 'aegis.db'
    return legacy if legacy.exists() and not new.exists() else new


def _env(name: str) -> AliasChoices:
    """PANOPTES_<NAME>, with the pre-rename AEGIS_<NAME> still accepted."""
    return AliasChoices(f'PANOPTES_{name}', f'AEGIS_{name}')


class Settings(BaseSettings):
    # env_ignore_empty: ``FOO=`` behaves like unset, so an empty FOO_KEYS falls back to FOO_KEY.
    model_config = SettingsConfigDict(extra='ignore', case_sensitive=False, env_file_encoding='utf-8', env_ignore_empty=True)

    # ── Application ───────────────────────────────────────────────────────
    demo_mode: bool = False
    cors_allow_origins: CsvList = ['http://localhost:8000', 'http://localhost:5173']
    log_level: str = 'INFO'
    log_format: str = Field('text', description='"text" for humans, "json" for log shippers')

    # ── Storage ───────────────────────────────────────────────────────────
    database_url: str = f'sqlite:///{_default_db()}'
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

    # ── Telegram bot (modules/telegram_bot.py) ────────────────────────────
    # From @BotFather. Empty: the bot is off.
    telegram_bot_token: str = ''

    # ── Scanner tuning ────────────────────────────────────────────────────
    chromium_path: str = Field('', validation_alias=_env('CHROMIUM_PATH'))

    # ── Discovery crawler (CertStream matcher) ────────────────────────────
    certstream_url: str = Field('wss://certstream.calidog.io', validation_alias=_env('CERTSTREAM_URL'))
    certstream_rate: int = Field(20, ge=1, validation_alias=_env('CERTSTREAM_RATE'))
    certstream_threshold: int = Field(40, validation_alias=_env('CERTSTREAM_THRESHOLD'))

    # ── Training dataset (modules/dataset) ────────────────────────────────
    # Collected daily at 16:40 until this week's budget is used up. 150 pages cost about 45 MB without screenshots.
    dataset_enabled: bool = True
    # Most the collection may download per week, in MB. 0: collect nothing by itself.
    dataset_weekly_mb: int = Field(40, ge=0)
    # The big phishing lists (about 5 MB together) are downloaded again once they are this old.
    feeds_max_age_hours: int = Field(24, ge=1)
    # Retrain daily from the lists already on disk and keep the new model only if it wins (modules/dataset/self_learning.py).
    self_learning: bool = True
    dataset_phish_per_run: int = Field(100, ge=0, le=2000)
    dataset_legit_per_run: int = Field(50, ge=0, le=2000)
    dataset_screenshots: bool = False
    # USOM (Siber Güvenlik Başkanlığı) as a local-only phishing source. Off by default: its terms
    # forbid reproducing or redistributing the list without written permission. See modules/dataset/sources.py.
    dataset_usom: bool = False
    # PhishStats API key (psk_...). Optional: without it the public API allows 50 requests a day.
    phishstats_api_key: str = ''
    # Learning loop: drift alarms and weekly weight proposals go to this address (needs SMTP_*).
    dataset_alert_email: str = ''
    # Retention: HTML + screenshots of the dataset stay under this many MB; oldest samples go first.
    dataset_max_mb: int = Field(5000, ge=50)
    dataset_update_readme: bool = False
    # Open undecided links in the guarded browser during a live check (needs Chromium; skipped without it).
    visual_screenshots: bool = True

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
            raise ValueError('DATABASE_URL must be a SQLite file URL, e.g. sqlite:///./data/panoptes.db')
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
