"""Issue #6: more phishing sources, per-source quotas, per-operator caps, hard negatives,
per-source evaluation and the intake numbers behind the acceptance criteria."""
from collections import Counter

import pytest

from app.config import get_settings
from modules.dataset import collect, evaluate, metrics, sources
from modules.dataset.store import Sample, Store, url_hash
from modules.engine import feeds

LOGIN = ('<html><head><title>Giriş</title></head><body><form action="/login">'
         '<input name="username"><input type="password" name="password"></form>' + 'x' * 400 + '</body></html>')
PLAIN = '<html><head><title>Haberler</title></head><body>' + 'x' * 400 + '</body></html>'


def _sample(url, label, source, html=PLAIN, day='2026-12-08', status=200):
    return Sample(url, label, source, f'{day}T10:00:00+00:00', status, url, html)


# ── sources ──────────────────────────────────────────────────────────

def test_as_url_normalises_feed_lines():
    assert sources.as_url('evil.top') == 'https://evil.top'
    assert sources.as_url(' http://a.example/x ') == 'http://a.example/x'
    assert sources.as_url('# comment') is None
    assert sources.as_url('') is None
    assert sources.as_url('ftp://188.128.111.33/iptv/view.html') is None


def test_cap_key_is_the_operator_not_the_hosting_company():
    assert sources.cap_key('https://login.secure.evil-kit.top/a') == 'evil-kit.top'
    # On shared hosting every subdomain is a different person.
    assert sources.cap_key('https://binance-red-packet.vercel.app/') == 'binance-red-packet.vercel.app'
    assert sources.cap_key('https://foo.weebly.com/') == 'foo.weebly.com'
    assert sources.cap_key('https://sites.google.com/view/x') == 'sites.google.com'


def test_usom_rows_keep_only_phishing_domains_and_urls_newest_first():
    payload = {'models': [
        {'url': 'old-phish.site', 'type': 'domain', 'desc': 'PH', 'date': '2026-12-08 10:00:00'},
        {'url': 'bank-phish.top', 'type': 'domain', 'desc': 'BP', 'date': '2026-12-09 10:00:00'},
        {'url': 'malware.example', 'type': 'domain', 'desc': 'MD', 'date': '2026-12-09 11:00:00'},
        {'url': '203.0.113.7', 'type': 'ip', 'desc': 'PH', 'date': '2026-12-09 12:00:00'},
        {'url': 'https://x.example/login', 'type': 'url', 'desc': 'PH', 'date': '2026-12-09 09:00:00'},
    ]}
    assert sources.usom_rows(payload) == ['https://bank-phish.top', 'https://x.example/login', 'https://old-phish.site']
    assert sources.usom_rows({}) == []


def test_remote_source_falls_back_to_the_last_good_copy(tmp_path, monkeypatch):
    monkeypatch.setattr(sources, 'SOURCE_CACHE', tmp_path)

    class Ok:
        status_code = 200
        text = 'https://a.example/\n'
    monkeypatch.setattr(sources, 'safe_get', lambda *a, **k: Ok())
    assert sources._remote_text('phishunt', 'https://feed.example/') == 'https://a.example/\n'

    def down(*a, **k):
        raise ConnectionError('feed down')
    monkeypatch.setattr(sources, 'safe_get', down)
    assert sources._remote_text('phishunt', 'https://feed.example/') == 'https://a.example/\n'
    assert sources._remote_text('never-fetched', 'https://feed.example/') is None


def test_phishstats_rows_keep_scored_phishing_newest_first():
    payload = [
        {'url': 'https://old-kit.top/login', 'score': 9, 'date': '2026-12-08T10:00:00.000Z'},
        {'url': 'https://maybe.example/', 'score': 2, 'date': '2026-12-09T10:00:00.000Z'},
        {'url': 'new-kit.xyz/giris', 'score': '7.5', 'date': '2026-12-09T11:00:00.000Z'},
        {'url': 'ftp://files.example/', 'score': 10, 'date': '2026-12-09T09:00:00.000Z'},
        {'url': 'https://bad-score.example/', 'score': 'n/a', 'date': '2026-12-09T09:00:00.000Z'},
        'not a row',
    ]
    assert sources.phishstats_rows(payload) == ['https://new-kit.xyz/giris', 'https://old-kit.top/login']
    assert sources.phishstats_rows({'error': 'quota'}) == []


def test_phishstats_pages_and_sends_the_key_only_when_set(tmp_path, monkeypatch):
    import json
    monkeypatch.setattr(sources, 'SOURCE_CACHE', tmp_path)
    seen = []

    class R:
        status_code = 200

        def __init__(self, text):
            self.text = text

    def fake_get(url, headers=None, **kw):
        seen.append((url, headers))
        page = int(url.split('_p=')[1].split('&')[0])
        return R(json.dumps([{'url': f'https://kit{page}.top/', 'score': 8, 'date': '2026-12-09'}]))
    monkeypatch.setattr(sources, 'safe_get', fake_get)

    assert sources.phishstats() == [f'https://kit{i}.top/' for i in range(sources.PHISHSTATS_PAGES)]
    assert len(seen) == sources.PHISHSTATS_PAGES and all('X-API-Key' not in h for _, h in seen)
    assert all('api.phishstats.info' in u and '_size=100' in u for u, _ in seen)

    seen.clear()
    monkeypatch.setenv('PHISHSTATS_API_KEY', 'psk_test')
    sources.phishstats()
    assert all(h['X-API-Key'] == 'psk_test' for _, h in seen)


def test_phishstats_is_a_dataset_source_but_not_an_engine_feed():
    from modules.engine import feeds as engine_feeds
    assert 'phishstats' in {s.name for s in sources.phishing_sources()}
    assert 'phishstats' not in {f.name for f in engine_feeds.FEEDS}


def test_usom_is_off_unless_enabled_and_a_broken_source_is_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(feeds, 'FEED_DIR', tmp_path)
    (tmp_path / 'openphish.txt').write_text('https://o1.example/\n')
    monkeypatch.setattr(sources, 'phishunt', lambda: ['https://hunt.example/'])
    monkeypatch.setattr(sources, 'phishing_database', lambda: (_ for _ in ()).throw(RuntimeError('broken')))
    monkeypatch.setattr(sources, 'phishstats', lambda: [])
    called = []
    monkeypatch.setattr(sources, 'usom', lambda: called.append(1) or ['https://usom.example/'])

    got = sources.phishing_by_source()
    assert {name for name, urls in got.items() if urls} == {'openphish', 'phishunt'}
    assert 'phishing_database' not in got and 'usom' not in got and not called

    monkeypatch.setenv('DATASET_USOM', 'true')  # get_settings() rebuilds when the environment changes
    assert get_settings().dataset_usom
    assert sources.phishing_by_source()['usom'] == ['https://usom.example/']


def test_login_pages_list_is_clean():
    pages = sources.login_pages()
    assert len(pages) >= 80
    assert len(pages) == len(set(pages))
    assert all(p.startswith('https://') for p in pages)
    # Both Turkish services and global sign-ins are covered.
    assert any('turkiye.gov.tr' in p for p in pages) and any('microsoftonline.com' in p for p in pages)


def test_legit_candidates_put_hard_negatives_first(monkeypatch):
    monkeypatch.setattr(sources, '_tranco_domains', lambda: ['news.example'])
    cands = sources.legit_candidates()
    assert cands[0][1] == 'login'
    assert ('https://news.example', 'tranco') in cands


# ── allocation ───────────────────────────────────────────────────────

def test_no_source_fills_more_than_its_share_while_others_have_candidates():
    big = [(f'https://p{i}.big-kit.top/', 'openphish') for i in range(50)]
    small = [(f'https://s{i}-small.top/', 'phishunt') for i in range(5)]
    got = collect.allocate(big + small, set(), 10)
    counts = Counter(src for _, src in got)
    # 'big-kit.top' is one operator: two rows at most per run, whatever the feed says.
    assert counts['openphish'] == 2 and counts['phishunt'] == 5


def test_quota_relaxes_when_other_sources_run_dry():
    a = [(f'https://a{i}.example/', 'openphish') for i in range(20)]
    b = [('https://b0.example/', 'phishunt')]
    got = collect.allocate(a + b, set(), 10)
    assert len(got) == 10 and Counter(s for _, s in got) == {'openphish': 9, 'phishunt': 1}


def test_operator_cap_counts_what_the_set_already_holds():
    cands = [(f'https://kit.example/{i}', 'openphish') for i in range(5)] + [('https://other.example/', 'openphish')]
    assert [u for u, _ in collect.allocate(cands, set(), 5, Counter({'kit.example': collect.DOMAIN_CAP_TOTAL}))] == ['https://other.example/']
    assert len([u for u, _ in collect.allocate(cands, set(), 5) if 'kit.example' in u]) == collect.DOMAIN_CAP_RUN


def test_allocation_skips_known_and_duplicate_urls():
    known = {url_hash('https://old.example/')}
    cands = [('https://old.example/', 'openphish'), ('https://a.example/', 'openphish'), ('https://a.example/', 'phishunt')]
    assert collect.allocate(cands, known, 5) == [('https://a.example/', 'openphish')]


def test_pick_legit_takes_login_pages_before_the_random_draw():
    cands = [(f'https://t{i}.example/', 'tranco') for i in range(10)] + [('https://bank.example/login', 'login')]
    assert collect.pick_legit(cands, set(), 3)[0] == ('https://bank.example/login', 'login')


def test_run_uses_operator_caps_from_the_store(tmp_path, monkeypatch):
    store = Store(tmp_path)
    for i in range(collect.DOMAIN_CAP_TOTAL):
        store.add(_sample(f'https://kit.example/{i}', 1, 'openphish'))
    monkeypatch.setattr(sources, 'phishing_candidates', lambda: [('https://kit.example/new', 'phishunt'), ('https://fresh.example/', 'phishunt')])
    monkeypatch.setattr(sources, 'legit_candidates', lambda: [])
    monkeypatch.setattr(collect, 'fetch_page', lambda url: None)
    monkeypatch.setattr(collect, 'fetch_mobile_page', lambda url: None)
    monkeypatch.setattr(collect, 'live_network', lambda t: None)
    monkeypatch.setattr(collect, 'domain_created', lambda reg: None)
    assert collect.run(5, 0, screenshots=False, store=store)['captured'] == 1
    assert store.cap_counts(label=1)['fresh.example'] == 1


# ── evaluation ───────────────────────────────────────────────────────

def test_hard_negatives_are_judged_on_their_content_not_the_trusted_list():
    as_login = _sample('https://www.garantibbva.com.tr/giris', 0, 'login', LOGIN)
    as_ranked = _sample('https://www.garantibbva.com.tr/giris', 0, 'tranco', LOGIN)
    login_codes = {s.code for s in evaluate.signals_for(as_login)}
    assert 'trusted_domain' not in login_codes
    # The brand is on its own domain: neither impersonation nor its own login form counts against it.
    assert not login_codes & {'brand_login_offsite', 'brand_on_page', 'password_form'}
    assert {s.code for s in evaluate.signals_for(as_ranked)} == {'trusted_domain'}


def test_report_breaks_results_down_by_source():
    rows = [evaluate.Scored(_sample('https://a.example/', 1, 'openphish'), [], 70),
            evaluate.Scored(_sample('https://b.example/', 1, 'phishunt'), [], 10),
            evaluate.Scored(_sample('https://c.example/', 0, 'login'), [], 40)]
    by = evaluate.report(rows)['by_source']
    assert by['openphish']['detection_30'] == 1.0 and by['phishunt']['detection_30'] == 0.0
    assert by['login']['false_positive_30'] == 1.0


@pytest.mark.parametrize('page', [
    '<title>Warning: Suspected Phishing Site Ahead!</title>',
    "<h1>There isn't a GitHub Pages site here.</h1>",
    '<p>This domain has expired. Renew it now.</p>',
    '<h1>Index of /</h1>',
    '<p>Bu alan adı satılıktır</p>',
])
def test_new_takedown_patterns(page):
    assert evaluate.is_takedown(_sample('https://x.example/', 1, 'openphish', page + 'x' * 300))


def test_takedown_never_hides_a_live_form():
    assert not evaluate.is_takedown(_sample('https://x.example/', 1, 'openphish', '<h1>Index of /</h1>' + LOGIN))


# ── intake metrics ───────────────────────────────────────────────────

def test_asks_for_secrets_spots_login_and_card_forms():
    assert metrics.asks_for_secrets(LOGIN)
    assert metrics.asks_for_secrets('<form><input name="card_number"><input name="cvv"></form>')
    assert not metrics.asks_for_secrets('<form><input name="q" type="search"></form>')
    assert not metrics.asks_for_secrets(PLAIN)


def test_daily_intake_fills_missing_days_and_counts_alive(tmp_path):
    from datetime import UTC, datetime
    store = Store(tmp_path)
    store.add(_sample('https://a.example/', 1, 'openphish', day='2026-12-08'))
    store.add(_sample('https://b.example/', 1, 'phishunt', day='2026-12-08', status=None))
    store.add(_sample('https://c.example/', 0, 'login', LOGIN, day='2026-12-09'))
    rows = metrics.daily(store, 3, today=datetime(2026, 12, 9, tzinfo=UTC))
    assert [r['day'] for r in rows] == ['2026-12-07', '2026-12-08', '2026-12-09']
    assert rows[0]['new'] == 0
    assert rows[1]['new'] == 2 and rows[1]['alive'] == 1 and rows[1]['alive_share'] == 0.5
    assert rows[1]['sources'] == {'openphish': 1, 'phishunt': 1}
    assert rows[2]['legit'] == 1


def test_legit_form_share_and_summary(tmp_path):
    store = Store(tmp_path)
    store.add(_sample('https://bank.example/login', 0, 'login', LOGIN))
    store.add(_sample('https://news.example/', 0, 'tranco', PLAIN))
    store.add(_sample('https://p.example/', 1, 'openphish', LOGIN))
    share = metrics.legit_form_share(store)
    assert share == {'legit_alive': 2, 'with_login_or_payment_form': 1, 'share': 0.5}
    s = metrics.summary(store, 7)
    assert s['by_source']['login'] == {'samples': 1, 'alive': 1} and len(s['daily']) == 7
