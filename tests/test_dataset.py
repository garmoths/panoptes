from datetime import UTC, datetime

from modules.dataset import collect, sources, tasks
from modules.dataset.store import Sample, Store, url_hash
from modules.engine import feeds
from modules.engine.page_signals import Page

HTML = '<html><head><title>Giriş</title></head><body>' + 'x' * 300 + '</body></html>'


def test_store_round_trip_and_stats(tmp_path):
    store = Store(tmp_path)
    store.add(Sample('https://phish.example/login', 1, 'openphish', '2026-12-02T00:00:00+00:00', 200, 'https://phish.example/login', HTML, True))
    store.add(Sample('https://dead.example/', 1, 'phishtank', '2026-12-02T00:00:00+00:00'))
    store.add(Sample('https://shop.example/', 0, 'tranco', '2026-12-02T00:00:00+00:00', 200, 'https://shop.example/', HTML))

    assert store.known() == {url_hash(u) for u in ('https://phish.example/login', 'https://dead.example/', 'https://shop.example/')}
    alive = list(store.load())
    assert {s.url for s in alive} == {'https://phish.example/login', 'https://shop.example/'}
    assert next(s for s in alive if s.label == 1).html == HTML
    assert len(list(store.load(alive_only=False))) == 3
    assert store.stats() == {'phishing': 2, 'phishing_alive': 1, 'phishing_screenshots': 1,
                             'legit': 1, 'legit_alive': 1, 'legit_screenshots': 0}


def test_a_url_is_stored_only_once(tmp_path):
    store = Store(tmp_path)
    for _ in range(2):
        store.add(Sample('https://phish.example/', 1, 'openphish', '2026-12-02T00:00:00+00:00'))
    assert store.stats()['phishing'] == 1


def test_pick_skips_known_and_duplicate_urls():
    known = {url_hash('https://old.example/')}
    cands = [('https://old.example/', 'openphish'), ('https://a.example/', 'openphish'),
             ('https://a.example/', 'phishtank'), ('https://b.example/', 'phishing_army')]
    assert [u for u, _ in collect.pick(cands, known, 5, shuffle=False)] == ['https://a.example/', 'https://b.example/']
    assert len(collect.pick(cands, known, 1, shuffle=False)) == 1


def test_phishing_candidates_interleave_feeds(tmp_path, monkeypatch):
    monkeypatch.setattr(feeds, 'FEED_DIR', tmp_path)
    (tmp_path / 'openphish.txt').write_text('https://o1.example/a\nhttps://o2.example/b\nhttps://o3.example/c\n')
    (tmp_path / 'phishing_army.txt').write_text('army1.example\n\n')
    got = sources.phishing_candidates()
    assert got[:3] == [('https://o1.example/a', 'openphish'), ('https://army1.example', 'phishing_army'), ('https://o2.example/b', 'openphish')]
    assert len(got) == 4


def test_run_snapshots_new_candidates(tmp_path, monkeypatch):
    monkeypatch.setattr(sources, 'phishing_candidates', lambda: [('https://phish.example/login', 'openphish'), ('https://gone.example/', 'phishtank')])
    monkeypatch.setattr(sources, 'legit_candidates', lambda: [('https://shop.example/', 'tranco')])
    pages = {'https://phish.example/login': Page('https://phish.example/login', 200, HTML), 'https://shop.example/': Page('https://shop.example/', 200, HTML)}
    monkeypatch.setattr(collect, 'fetch_page', lambda url: pages.get(url))
    monkeypatch.setattr(collect, 'domain_created', lambda reg: datetime(2026, 11, 30, tzinfo=UTC))
    shots = []
    monkeypatch.setattr(collect, 'screenshot', lambda store, key, url: shots.append((key, url)) or True)

    store = Store(tmp_path)
    result = collect.run(5, 5, store=store)

    assert result['captured'] == 3 and result['alive'] == 2 and result['screenshots'] == 2
    assert sorted(shots) == sorted((url_hash(u), u) for u in ('https://phish.example/login', 'https://shop.example/'))
    phish = next(s for s in store.load() if s.label == 1)
    assert phish.source == 'openphish' and phish.created.startswith('2026-11-30')
    # A second run finds nothing new: every URL is captured once.
    assert collect.run(5, 5, store=store)['captured'] == 0


def test_run_without_screenshots(tmp_path, monkeypatch):
    monkeypatch.setattr(sources, 'phishing_candidates', lambda: [('https://phish.example/', 'openphish')])
    monkeypatch.setattr(sources, 'legit_candidates', lambda: [])
    monkeypatch.setattr(collect, 'fetch_page', lambda url: Page(url, 200, HTML))
    monkeypatch.setattr(collect, 'domain_created', lambda reg: None)
    monkeypatch.setattr(collect, 'screenshot', lambda store, key, url: (_ for _ in ()).throw(AssertionError('no browser')))
    assert collect.run(5, 0, screenshots=False, store=Store(tmp_path))['screenshots'] == 0


def test_daily_task_respects_the_switch(monkeypatch):
    monkeypatch.setenv('DATASET_ENABLED', 'false')
    monkeypatch.setattr(collect, 'run', lambda *a, **k: (_ for _ in ()).throw(AssertionError('should not run')))
    assert tasks.collect_daily() is None
