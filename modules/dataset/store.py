"""On-disk dataset: a small SQLite index plus gzipped HTML and PNG screenshots.

Kept apart from the application database on purpose: it is bulky, append-only and
safe to delete. One row per URL (sha256 of the URL); a URL is captured only once.
"""
import gzip
import hashlib
import json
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
-- (mobile_status, mobile_final_url, mobile_bytes: the Turkish mobile view, added by MIGRATIONS)
CREATE TABLE IF NOT EXISTS runs (at TEXT PRIMARY KEY, result TEXT NOT NULL);  -- evaluation history (JSON)
'''


#: Columns added after the first release; created on open when an older index lacks them.
MIGRATIONS = {
    'mobile_status': 'INTEGER',      # HTTP status of the Turkish mobile view (cloaking check)
    'mobile_final_url': 'TEXT',
    'mobile_bytes': 'INTEGER NOT NULL DEFAULT 0',
    'network': 'TEXT',               # JSON: certificate, DNS, hosting, registrar at capture time (issue #11)
    'visual': 'TEXT',                # JSON: perceptual hashes of the page's icons/logos and screenshot (issue #9)
}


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
    mobile_status: int | None = None
    mobile_final_url: str | None = None
    mobile_html: str = ''
    network: dict | None = None
    visual: dict | None = None

    @property
    def key(self) -> str:
        return url_hash(self.url)

    @property
    def desktop_alive(self) -> bool:
        return bool(self.status and self.status < 400 and len(self.html) > 200)

    @property
    def mobile_alive(self) -> bool:
        return bool(self.mobile_status and self.mobile_status < 400 and len(self.mobile_html) > 200)

    @property
    def alive(self) -> bool:
        return self.desktop_alive or self.mobile_alive


class Store:
    def __init__(self, root: Path | None = None):
        # Resolved at call time, so tests (and tools) can point the default elsewhere.
        self.root: Path = root or DATASET_DIR
        self.html_dir = self.root / 'html'
        self.shot_dir = self.root / 'shots'
        for d in (self.html_dir, self.shot_dir):
            d.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript(SCHEMA)
            have = {row[1] for row in db.execute('PRAGMA table_info(samples)')}
            for column, kind in MIGRATIONS.items():
                if column not in have:
                    db.execute(f'ALTER TABLE samples ADD COLUMN {column} {kind}')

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

    def mobile_path(self, key: str) -> Path:
        return self.html_dir / f'{key}.mobile.html.gz'

    def add(self, s: Sample) -> None:
        if s.html:
            with gzip.open(self.html_dir / f'{s.key}.html.gz', 'wt', encoding='utf-8') as f:
                f.write(s.html)
        if s.mobile_html:
            with gzip.open(self.mobile_path(s.key), 'wt', encoding='utf-8') as f:
                f.write(s.mobile_html)
        with self._db() as db:
            db.execute('INSERT OR IGNORE INTO samples (url_hash, url, label, source, captured_at, status, final_url, html_bytes,'
                       ' screenshot, created, mobile_status, mobile_final_url, mobile_bytes, network, visual)'
                       ' VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                       (s.key, s.url, s.label, s.source, s.captured_at, s.status, s.final_url, len(s.html.encode()),
                        int(s.screenshot), s.created, s.mobile_status, s.mobile_final_url, len(s.mobile_html.encode()),
                        json.dumps(s.network) if s.network is not None else None,
                        json.dumps(s.visual) if s.visual is not None else None))

    def set_network(self, url: str, network: dict) -> None:
        with self._db() as db:
            db.execute('UPDATE samples SET network = ? WHERE url_hash = ?', (json.dumps(network), url_hash(url)))

    def set_screenshot(self, url: str) -> None:
        with self._db() as db:
            db.execute('UPDATE samples SET screenshot = 1 WHERE url_hash = ?', (url_hash(url),))

    def set_visual(self, url: str, visual: dict) -> None:
        with self._db() as db:
            db.execute('UPDATE samples SET visual = ? WHERE url_hash = ?', (json.dumps(visual), url_hash(url)))

    def load(self, *, alive_only: bool = True) -> Iterator[Sample]:
        with self._db() as db:
            rows = db.execute('SELECT url, label, source, captured_at, status, final_url, screenshot, created,'
                              ' mobile_status, mobile_final_url, network, visual FROM samples').fetchall()
        for url, label, source, captured_at, status, final_url, shot, created, m_status, m_final, network, visual in rows:
            key = url_hash(url)
            path, mpath = self.html_dir / f'{key}.html.gz', self.mobile_path(key)
            html = gzip.open(path, 'rt', encoding='utf-8').read() if path.exists() else ''
            mobile = gzip.open(mpath, 'rt', encoding='utf-8').read() if mpath.exists() else ''
            s = Sample(url, label, source, captured_at, status, final_url, html, bool(shot), created, m_status, m_final, mobile,
                       json.loads(network) if network else None, json.loads(visual) if visual else None)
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
        with self._db() as db:
            rows = db.execute('SELECT result FROM runs ORDER BY at DESC LIMIT ?', (limit,)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def stats(self) -> dict[str, int]:
        with self._db() as db:
            q = ('SELECT label, COUNT(*), SUM((status < 400 AND html_bytes > 200) OR (mobile_status < 400 AND mobile_bytes > 200)),'
                 ' SUM(screenshot) FROM samples GROUP BY label')
            rows = {label: (n, alive or 0, shots or 0) for label, n, alive, shots in db.execute(q)}
        phish, legit = rows.get(1, (0, 0, 0)), rows.get(0, (0, 0, 0))
        return {'phishing': phish[0], 'phishing_alive': phish[1], 'phishing_screenshots': phish[2],
                'legit': legit[0], 'legit_alive': legit[1], 'legit_screenshots': legit[2]}
