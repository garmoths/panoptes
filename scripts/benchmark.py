"""Measure the Panoptes engine on live phishing and legitimate sites.

    python scripts/benchmark.py collect   # fetch a fresh labelled snapshot set (network, ~10 min)
    python scripts/benchmark.py score     # score the snapshots with lists OFF and print metrics
    python scripts/benchmark.py score --dataset   # score the daily-collected set in data/dataset/ instead

Phishing comes from the current OpenPhish feed, legitimate sites from the
Tranco ranking (ranks 500-5000, excluding domains on the engine's trusted list
so the whitelist cannot inflate the result). Pages are stored once in
data/benchmark/ so scoring is repeatable; domain ages come from the RDAP cache.
Rows are split by hash into a tuning half and a held-out half; only the
held-out half is reported.
"""
import argparse
import gzip
import hashlib
import io
import json
import random
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import DATA_DIR  # noqa: E402
from app.outbound import safe_get  # noqa: E402
from modules.engine import score as engine_score  # noqa: E402
from modules.engine.brands import known_good  # noqa: E402
from modules.engine.page_signals import Page  # noqa: E402
from modules.engine.score import analyze_url, fetch_page  # noqa: E402
from modules.engine.signals import parse  # noqa: E402

OUT = DATA_DIR / 'benchmark'
SNAPSHOTS = OUT / 'snapshots.jsonl.gz'
OPENPHISH = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'
TRANCO = 'https://tranco-list.eu/top-1m.csv.zip'
# Popular Turkish sites with login or payment pages, outside the trusted list on purpose.
TURKISH = '''sahibinden.com yemeksepeti.com ciceksepeti.com morhipo.com boyner.com.tr lcwaikiki.com koton.com mavi.com
defacto.com.tr gittigidiyor.com teknosa.com vatanbilgisayar.com mediamarkt.com.tr kitapyurdu.com dr.com.tr idefix.com
biletix.com obilet.com enuygun.com pegasus.com.tr ajet.com sozcu.com.tr hurriyet.com.tr milliyet.com.tr ntv.com.tr
eksisozluk.com donanimhaber.com technopat.net webtekno.com shiftdelete.net bein.com.tr exxen.com blutv.com
gain.tv tod.tv iyzico.com param.com.tr tosla.com colendi.com bigpara.hurriyet.com.tr letgo.com arabam.com
emlakjet.com hepsiemlak.com zingat.com kariyer.net yenibiris.com secretcv.com armut.com marti.tech bitaksi.com
'''.split()


def _get(url: str, **kw) -> bytes:
    return safe_get(url, headers={'User-Agent': 'Panoptes-benchmark/1.0'}, timeout=60, max_bytes=50_000_000, **kw).content


def collect(n_phish: int, n_legit: int) -> None:
    phish = [u for u in _get(OPENPHISH).decode().split() if u.startswith('http')][:n_phish]
    with zipfile.ZipFile(io.BytesIO(_get(TRANCO))) as z:
        ranked = [line.split(',')[1].strip() for line in z.read(z.namelist()[0]).decode().splitlines()[500:5000]]
    good = known_good()
    pool = [d for d in ranked if parse(d).registrable not in good]
    random.Random(7).shuffle(pool)
    legit = ['https://' + d for d in pool[: n_legit - len(TURKISH)]] + ['https://' + d for d in TURKISH]
    rows = [(u, 1) for u in phish] + [(u, 0) for u in legit]

    def snap(row):
        url, label = row
        page = fetch_page(parse(url).url)
        return {'url': url, 'label': label, 'final_url': page.url if page else None,
                'status': page.status if page else None, 'html': page.html if page else ''}

    OUT.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(24) as pool_, gzip.open(SNAPSHOTS, 'wt') as f:
        for i, rec in enumerate(pool_.map(snap, rows), 1):
            f.write(json.dumps(rec) + '\n')
            if i % 50 == 0:
                print(f'{i}/{len(rows)}', flush=True)
    print(f'saved {len(rows)} rows -> {SNAPSHOTS}')


def _load() -> list[dict]:
    with gzip.open(SNAPSHOTS, 'rt') as f:
        return [json.loads(line) for line in f]


def held_out(url: str) -> bool:
    return int(hashlib.sha256(url.encode()).hexdigest(), 16) % 2 == 1


def _load_dataset() -> list[dict]:
    from modules.dataset.store import Store
    return [{'url': s.url, 'label': s.label, 'final_url': s.final_url, 'status': s.status, 'html': s.html} for s in Store().load()]


def score(show_misses: bool, dataset: bool = False) -> None:
    loaded = _load_dataset() if dataset else _load()
    rows = [r for r in loaded if r['status'] and r['status'] < 400 and len(r['html']) > 200]
    def one(r):
        page = Page(r['final_url'], r['status'], r['html'])
        res = analyze_url(r['url'], fetch=lambda _u, p=page: p, use_lists=False)
        return r, res
    with ThreadPoolExecutor(16) as pool:
        results = list(pool.map(one, rows))

    def report(name, subset):
        p = [res.risk for r, res in subset if r['label'] == 1]
        n = [res.risk for r, res in subset if r['label'] == 0]
        for thr, label in ((60, 'danger'), (30, 'suspicious+')):
            tpr = sum(x >= thr for x in p) / max(len(p), 1)
            fpr = sum(x >= thr for x in n) / max(len(n), 1)
            print(f'  {name:9} {label:12} detection {tpr:6.1%}  false-positive {fpr:6.1%}   (phish={len(p)}, legit={len(n)})')

    print(f'K={engine_score.K}  reachable rows: {len(results)} (of {len(loaded)})')
    report('tune', [x for x in results if not held_out(x[0]['url'])])
    report('held-out', [x for x in results if held_out(x[0]['url'])])

    codes: dict[str, list[int]] = {}
    for r, res in results:
        for s in res.signals:
            codes.setdefault(s['code'], [0, 0])[r['label']] += 1
    print('\n  signal               legit  phish')
    for code, (n0, n1) in sorted(codes.items(), key=lambda kv: -kv[1][1]):
        print(f'  {code:20} {n0:5}  {n1:5}')
    if show_misses:
        print('\nmissed phishing (risk<30):')
        for r, res in results:
            if r['label'] == 1 and res.risk < 30:
                print(f"  {res.risk:3} {r['url'][:90]}  [{', '.join(s['code'] for s in res.signals)}]")
        print('\nfalse alarms (risk>=30):')
        for r, res in results:
            if r['label'] == 0 and res.risk >= 30:
                print(f"  {res.risk:3} {r['url'][:90]}  [{', '.join(s['code'] for s in res.signals)}]")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('cmd', choices=['collect', 'score'])
    ap.add_argument('--phish', type=int, default=300)
    ap.add_argument('--legit', type=int, default=300)
    ap.add_argument('--misses', action='store_true')
    ap.add_argument('--dataset', action='store_true', help='score data/dataset/ (daily collector) instead of the snapshot file')
    ap.add_argument('--k', type=float, help='override the squash constant')
    a = ap.parse_args()
    if a.k:
        engine_score.K = a.k
    collect(a.phish, a.legit) if a.cmd == 'collect' else score(a.misses, a.dataset)
