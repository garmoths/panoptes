"""Write extension/trusted.json from the engine's own lists.

    .venv/bin/python scripts/build_extension_data.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from modules.engine.brands import SHARED_HOSTS, USER_CONTENT_HOSTS, known_good  # noqa: E402

TARGET = ROOT / 'extension' / 'trusted.json'


def build() -> str:
    lists = {'trusted': sorted(known_good() - SHARED_HOSTS), 'userContent': sorted(SHARED_HOSTS | USER_CONTENT_HOSTS)}
    return json.dumps(lists, indent=0, ensure_ascii=False) + '\n'


if __name__ == '__main__':
    TARGET.write_text(build(), encoding='utf-8')
