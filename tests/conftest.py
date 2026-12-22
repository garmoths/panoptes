"""Tests use disposable storage and never call paid/external services implicitly."""
import os
import tempfile
from pathlib import Path

import pytest

_TEST_ROOT = Path(tempfile.mkdtemp(prefix='panoptes-tests-'))
# Never read the developer's .env during tests.
os.environ['PANOPTES_ENV_FILE'] = ''
os.environ['DATABASE_URL'] = 'sqlite:///' + str(_TEST_ROOT / 'app.db')
os.environ['RUNTIME_DB_PATH'] = str(_TEST_ROOT / 'runtime.db')
os.environ['PDF_OUTPUT_DIR'] = str(_TEST_ROOT / 'reports')
os.environ['CELERY_BROKER_URL'] = 'memory://'
os.environ['DEMO_MODE'] = '0'
os.environ['CELERY_PRELOAD_MODELS'] = '0'
for key in ('GEMINI_API_KEY', 'GROQ_API_KEY', 'OPENAI_API_KEY', 'VIRUSTOTAL_API_KEYS', 'GOOGLE_SAFE_BROWSING_KEYS', 'URLSCAN_API_KEYS', 'ABUSE_API_KEY', 'ABUSEIPDB_API_KEYS',
            'SPAMHAUS_USERNAME', 'SPAMHAUS_PASSWORD', 'PHISHTANK_APP_KEY', 'SMTP_HOST', 'SMTP_PASSWORD'):
    os.environ[key] = ''


@pytest.fixture(scope='session', autouse=True)
def initialize_test_schema():
    # Build the shared test database through the real migrations, like ./run.sh does.
    from app.database import engine
    from app.migrations import upgrade_to_head
    upgrade_to_head(engine)
    yield
    engine.dispose()


@pytest.fixture(autouse=True)
def isolated_runtime(tmp_path, monkeypatch):
    monkeypatch.setenv('RUNTIME_DB_PATH', str(tmp_path / 'runtime.db'))
    monkeypatch.setenv('PDF_OUTPUT_DIR', str(tmp_path / 'reports'))
    # Learned artefacts on the developer's disk (kit index, trained weights) must not change test results.
    from modules.engine import kits, score
    monkeypatch.setattr(kits, 'KITS_FILE', tmp_path / 'engine' / 'kits.json')
    monkeypatch.setattr(score, 'WEIGHTS_FILE', tmp_path / 'engine' / 'weights.json')
    from modules.engine import learning, model, source_match, visual
    monkeypatch.setattr(learning, 'LEARNED_FILE', tmp_path / 'engine' / 'learned_threats.json')
    monkeypatch.setattr(source_match, 'INDEX_FILE', tmp_path / 'engine' / 'source_index.json')
    monkeypatch.setattr(source_match, 'BRAND_FILE', tmp_path / 'engine' / 'brand_sources.json')
    monkeypatch.setattr(model, 'MODEL_FILE', tmp_path / 'engine' / 'model.json')
    monkeypatch.setattr(visual, 'REFS_FILE', tmp_path / 'engine' / 'brand_visuals.json')
    monkeypatch.setattr(visual, 'LEARNED_FILE', tmp_path / 'engine' / 'visual_kits.json')
    from modules.engine import brand_links, feeds, url_model
    monkeypatch.setattr(brand_links, 'LEARNED', tmp_path / 'engine' / 'brand_links.json')
    monkeypatch.setattr(url_model, 'MODEL_FILE', tmp_path / 'engine' / 'url_model.npz')
    monkeypatch.setattr(feeds, 'FEED_DIR', tmp_path / 'engine' / 'feeds')
    from modules.dataset import self_learning
    monkeypatch.setattr(self_learning, 'HISTORY_FILE', tmp_path / 'engine' / 'learning_history.json')
    # Never read, migrate or prune the developer's real dataset (data/dataset/).
    from modules.dataset import loop, sources, store
    monkeypatch.setattr(store, 'DATASET_DIR', tmp_path / 'dataset')
    monkeypatch.setattr(sources, 'SOURCE_CACHE', tmp_path / 'dataset' / 'sources')
    monkeypatch.setattr(sources, 'TRANCO_CACHE', tmp_path / 'dataset' / 'tranco-500-5000.txt')
    monkeypatch.setattr(loop, 'PROPOSALS_DIR', tmp_path / 'dataset' / 'proposals')
    from modules.engine import network_signals
    monkeypatch.setattr(network_signals, 'NET_DIR', tmp_path / 'engine' / 'net')
    monkeypatch.setattr(network_signals, 'ASN_TABLE', tmp_path / 'engine' / 'ip2asn-v4.tsv.gz')
    monkeypatch.setattr(network_signals, 'RISKY_ASN_FILE', tmp_path / 'engine' / 'risky_asn.json')
    # Tarama önbelleği ana DB'de: her test boş önbellekle başlasın.
    from app.database import engine
    with engine.begin() as connection:
        connection.exec_driver_sql('DELETE FROM scan_results')
        connection.exec_driver_sql('DELETE FROM scan_events')
    # Modules that intentionally exercise a network response install their own mocks.
    import urllib.request

    import requests
    import urllib3
    def blocked(*args, **kwargs):
        raise requests.ConnectionError('External network disabled during tests')
    monkeypatch.setattr(requests.sessions.Session, 'request', blocked)
    monkeypatch.setattr(urllib3.HTTPConnectionPool, 'urlopen', blocked)

    monkeypatch.setattr(urllib.request, 'urlopen', blocked)

    import socket
    def blocked_socket(*args, **kwargs):
        raise OSError('External socket disabled during tests')
    def blocked_dns(*args, **kwargs):
        raise socket.gaierror('External DNS disabled during tests')
    monkeypatch.setattr(socket, 'create_connection', blocked_socket)
    monkeypatch.setattr(socket, 'getaddrinfo', blocked_dns)
