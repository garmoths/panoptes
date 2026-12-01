"""Uzun ömürlü CertStream dinleyicisi.

``./run.sh`` keşif işçisini başlatır ama bu dinleyiciyi başlatmaz; CertStream
kaynağı kullanılacaksa bu script ayrı bir süreç ya da servis (ör. systemd)
olarak çalıştırılır. Keşif açık ve etkin bir ``certstream``
kaynağı yokken boşta bekler; API anahtarı veya Redis gerektirmez.

Çalıştırma:
    .venv/bin/python scripts/run_certstream.py
Durdurma: Ctrl+C (SIGINT) veya SIGTERM.
"""
import signal
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.discovery.certstream import run  # noqa: E402


def main():
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    print('Panoptes CertStream dinleyicisi çalışıyor. Durdurmak için Ctrl+C.', flush=True)
    run(stop)
    print('Durduruldu.', flush=True)


if __name__ == '__main__':
    main()
