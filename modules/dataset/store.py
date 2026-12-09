"""On-disk dataset: a small SQLite index plus gzipped HTML and PNG screenshots.

Kept apart from the application database on purpose: it is bulky, append-only and
safe to delete. One row per URL (sha256 of the URL); a URL is captured only once.
"""
import gzip
import hashlib
import sqlite3
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from app.config import DATA_DIR

DATASET_DIR = DATA_DIR / 'dataset'

SCHEMA = '''
CREATE TABLE IF NOT EXISTS samples (
    url_hash    TEXT PRIMARY KEY,
    url         TEXT NOT NULL,
    label       INTEGER NOT NULL,          -- 1 phishing, 0 legitimate
    source      TEXT NOT NULL,             -- openphish | phishtank | phishing_army | phishunt | phishing_database | usom | tranco | turkish | login
    captured_at TEXT NOT NULL,             -- UTC ISO timestamp
    status      INTEGER,                   -- HTTP status, NULL when unreachable
    final_url   TEXT,
    html_bytes  INTEGER NOT NULL DEFAULT 0,
    screenshot  INTEGER NOT NULL DEFAULT 0,
    created     TEXT                       -- domain registration date from RDAP, if known
);
CREATE INDEX IF NOT EXISTS samples_label ON samples(label, captured_at);
CREATE TABLE IF NOT EXISTS runs (at TEXT PRIMARY KEY, result TEXT NOT NULL);  -- evaluation history (JSON)
'''


def url_hash(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()


@dataclass
class Sample:
    url: str
    label: int
    source: str
    captured_at: str
    status: int | None = None
    final_url: str | None = None
    html: str = ''
    screenshot: bool = False
    created: str | None = None

    @property
    def key(self) -> str:
        return url_hash(self.url)

    @property
    def alive(self) -> bool:
        return bool(self.status and self.status < 400 and len(self.html) > 200)


class Store:
    def __init__(self, root: Path = DATASET_DIR):
        self.root = root
        self.html_dir = root / 'html'
        self.shot_dir = root / 'shots'
        for d in (self.html_dir, self.shot_dir):
            d.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        con = sqlite3.connect(self.root / 'index.db', timeout=30)
        try:
            yield con
            con.commit()
        finally:
            con.close()

    def known(self) -> set[str]:
        with self._db() as db:
            return {row[0] for row in db.execute('SELECT url_hash FROM samples')}

    def rows(self) -> list[tuple[str, int, str, str, int | None, int]]:
        """(url, label, source, captured_at, status, html_bytes) for every sample, without loading HTML."""
        with self._db() as db:
            return db.execute('SELECT url, label, source, captured_at, status, html_bytes FROM samples').fetchall()

    def cap_counts(self, *, label: int | None = None) -> Counter:
        """Samples per operator (see ``sources.cap_key``), for the per-domain cap."""
        from .sources import cap_key
        return Counter(cap_key(url) for url, lab, *_ in self.rows() if label is None or lab == label)

    def shot_path(self, key: str) -> Path:
        return self.shot_dir / f'{key[:32]}.png'

    def add(self, s: Sample) -> None:
        if s.html:
            with gzip.open(self.html_dir / f'{s.key}.html.gz', 'wt', encoding='utf-8') as f:
                f.write(s.html)
        with self._db() as db:
            db.execute('INSERT OR IGNORE INTO samples VALUES (?,?,?,?,?,?,?,?,?,?)',
                       (s.key, s.url, s.label, s.source, s.captured_at, s.status, s.final_url,
                        len(s.html.encode()), int(s.screenshot), s.created))

    def load(self, *, alive_only: bool = True) -> Iterator[Sample]:
        with self._db() as db:
            rows = db.execute('SELECT url, label, source, captured_at, status, final_url, screenshot, created FROM samples').fetchall()
        for url, label, source, captured_at, status, final_url, shot, created in rows:
            path = self.html_dir / f'{url_hash(url)}.html.gz'
            html = gzip.open(path, 'rt', encoding='utf-8').read() if path.exists() else ''
            s = Sample(url, label, source, captured_at, status, final_url, html, bool(shot), created)
            if s.alive or not alive_only:
                yield s

    def remove(self, url: str) -> None:
        """Forget one sample's index row (its files are the caller's to delete)."""
        with self._db() as db:
            db.execute('DELETE FROM samples WHERE url_hash = ?', (url_hash(url),))

    def record_run(self, at: str, result_json: str) -> None:
        with self._db() as db:
            db.execute('INSERT OR REPLACE INTO runs VALUES (?, ?)', (at, result_json))

    def history(self, limit: int = 30) -> list[dict]:
        import json
        with self._db() as db:
            rows = db.execute('SELECT result FROM runs ORDER BY at DESC LIMIT ?', (limit,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def stats(self) -> dict[str, int]:
        with self._db() as db:
            q = 'SELECT label, COUNT(*), SUM(status < 400 AND html_bytes > 200), SUM(screenshot) FROM samples GROUP BY label'
            rows = {label: (n, alive or 0, shots or 0) for label, n, alive, shots in db.execute(q)}
        phish, legit = rows.get(1, (0, 0, 0)), rows.get(0, (0, 0, 0))
        return {'phishing': phish[0], 'phishing_alive': phish[1], 'phishing_screenshots': phish[2],
                'legit': legit[0], 'legit_alive': legit[1], 'legit_screenshots': legit[2]}
