"""The browser extension ships a copy of the engine's trusted list; it must not go stale."""
from scripts.build_extension_data import TARGET, build


def test_trusted_list_matches_the_engine():
    assert TARGET.read_text(encoding='utf-8') == build(), 'run: .venv/bin/python scripts/build_extension_data.py'
