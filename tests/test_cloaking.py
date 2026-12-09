"""Issue #10: a second, Turkish-mobile view of every page and the cloaking signal."""
import sqlite3

import pytest

from app.discovery.render import profile_options
from modules.dataset import collect, evaluate, metrics
from modules.dataset.store import Sample, Store
from modules.engine import cloaking
from modules.engine import score as engine
from modules.engine.page_signals import Page

KIT = ('<html><head><title>Garanti BBVA Giriş</title></head><body><h1>Garanti BBVA</h1>'
       '<form action="next.php"><input name="tckn"><input type="password" name="sifre"></form>' + 'x' * 400 + '</body></html>')
DECOY = '<html><head><title>Coming soon</title></head><body><p>Yakında</p></body></html>' + ' ' * 300
NEWS = '<html><head><title>Haberler</title></head><body>' + '<p>gündem haberi metni</p>' * 40 + '</body></html>'


def P(url, html, status=200):
    return Page(url, status, html)


# ── the comparison ───────────────────────────────────────────────────

def test_asks_secrets():
    assert cloaking.asks_secrets(KIT)
    assert cloaking.asks_secrets('<input name="kart_no"><input name="cvv">')
    assert not cloaking.asks_secrets('<form><input type="search" name="q"></form>')
    assert not cloaking.asks_secrets(NEWS)


def test_mobile_only_form_is_cloaking():
    sig = cloaking.compare(P('https://x.top/', DECOY), P('https://x.top/', KIT))
    assert sig and sig.code == 'cloaking' and sig.group == 'content' and 'telefondan' in sig.reason


def test_dead_desktop_view_with_a_mobile_form_is_cloaking():
    assert cloaking.compare(P('https://x.top/', '', 403), P('https://x.top/', KIT))
    assert cloaking.compare(None, P('https://x.top/', KIT))


def test_same_content_on_both_views_is_not_cloaking():
    assert cloaking.compare(P('https://bank.example/', KIT), P('https://bank.example/', KIT)) is None
    assert cloaking.compare(P('https://news.example/', NEWS), P('https://news.example/', NEWS)) is None
    assert cloaking.compare(P('https://news.example/', NEWS), None) is None
    assert cloaking.compare(P('https://news.example/', NEWS), P('https://news.example/', '', 500)) is None


def test_mobile_only_redirect_to_another_site_is_cloaking_unless_trusted():
    sig = cloaking.compare(P('https://x.top/', NEWS), P('https://kit-landing.xyz/a', NEWS))
    assert sig and 'kit-landing.xyz' in sig.reason
    # A brand's own app/mobile site on a trusted domain is normal.
    assert cloaking.compare(P('https://x.top/', NEWS), P('https://www.garantibbva.com.tr/', NEWS)) is None


def test_a_brand_own_login_page_is_never_cloaking():
    # Real false alarms: eBay answers the desktop bot 403, Yahoo builds its desktop form in script.
    assert cloaking.compare(P('https://signin.ebay.com/signin/', '', 403), P('https://signin.ebay.com/signin/', KIT)) is None
    assert cloaking.compare(P('https://login.yahoo.com/', DECOY), P('https://login.yahoo.com/', KIT)) is None
    # Shared hosting is not the brand, and kits that send the desktop bot to the real brand still cloak.
    assert cloaking.compare(P('https://x.vercel.app/', DECOY), P('https://x.vercel.app/', KIT))
    assert cloaking.compare(P('https://www.ebay.com/', NEWS), P('https://ebay-giris.top/', KIT))


# ── engine ───────────────────────────────────────────────────────────

def test_engine_judges_the_mobile_view_when_the_page_cloaks():
    _, signals, page, _ = engine.collect_url('https://cloaked-kit.top/', fetch=lambda u: P(u, DECOY),
                                             fetch_mobile=lambda u: P(u, KIT), rdap=lambda r: None)
    codes = {s.code for s in signals}
    assert 'cloaking' in codes and 'brand_login_offsite' in codes
    assert page is not None and 'sifre' in page.html


def test_engine_uses_the_mobile_view_when_only_it_answers():
    _, signals, page, checked = engine.collect_url('https://x.top/', fetch=lambda u: None,
                                                   fetch_mobile=lambda u: P(u, NEWS), rdap=lambda r: None)
    assert page is not None and 'content' in checked and 'cloaking' not in {s.code for s in signals}


def test_a_stub_fetcher_never_triggers_a_real_mobile_request(monkeypatch):
    monkeypatch.setattr(engine, 'fetch_mobile_page', lambda u: (_ for _ in ()).throw(AssertionError('network')))
    engine.collect_url('https://x.top/', fetch=lambda u: P(u, NEWS), rdap=lambda r: None)


def test_both_views_are_fetched_in_parallel():
    import threading
    both = threading.Barrier(2, timeout=2)

    def fetch(u):
        both.wait()
        return P(u, NEWS)
    desktop, mobile = engine._fetch_views('https://x.top/', fetch, fetch)
    assert desktop and mobile


def test_mobile_headers_look_like_a_turkish_iphone():
    assert 'iPhone' in cloaking.MOBILE_HEADERS['User-Agent'] and cloaking.MOBILE_HEADERS['Accept-Language'].startswith('tr-TR')


# ── dataset ──────────────────────────────────────────────────────────

def test_snapshot_keeps_both_views(monkeypatch):
    monkeypatch.setattr(collect, 'fetch_page', lambda url: P(url, DECOY))
    monkeypatch.setattr(collect, 'fetch_mobile_page', lambda url: P(url, KIT))
    monkeypatch.setattr(collect, 'live_network', lambda t: None)
    monkeypatch.setattr(collect, 'domain_created', lambda reg: None)
    s = collect.snapshot('https://cloaked-kit.top/', 1, 'openphish')
    assert s.html == DECOY and s.mobile_html == KIT and s.mobile_status == 200
    assert collect.cloaked(s) and collect.shot_target(s) == ('https://cloaked-kit.top/', 'mobile_tr')


def test_screenshot_profile_is_desktop_for_ordinary_pages():
    s = Sample('https://news.example/', 0, 'tranco', '2026-12-09T00:00:00+00:00', 200, 'https://news.example/', NEWS,
               mobile_status=200, mobile_final_url='https://news.example/', mobile_html=NEWS)
    assert not collect.cloaked(s) and collect.shot_target(s) == ('https://news.example/', 'desktop')


def test_mobile_view_round_trips_and_old_indexes_are_migrated(tmp_path):
    con = sqlite3.connect(tmp_path / 'index.db')
    con.execute('CREATE TABLE samples (url_hash TEXT PRIMARY KEY, url TEXT NOT NULL, label INTEGER NOT NULL, source TEXT NOT NULL,'
                ' captured_at TEXT NOT NULL, status INTEGER, final_url TEXT, html_bytes INTEGER NOT NULL DEFAULT 0,'
                ' screenshot INTEGER NOT NULL DEFAULT 0, created TEXT)')
    con.execute("INSERT INTO samples VALUES ('h', 'https://old.example/', 1, 'openphish', '2026-12-01T00:00:00+00:00', 200, NULL, 0, 0, NULL)")
    con.commit()
    con.close()
    store = Store(tmp_path)
    store.add(Sample('https://cloaked-kit.top/', 1, 'openphish', '2026-12-09T00:00:00+00:00', 403, 'https://cloaked-kit.top/', '',
                     mobile_status=200, mobile_final_url='https://cloaked-kit.top/', mobile_html=KIT))
    loaded = {s.url: s for s in store.load(alive_only=False)}
    assert loaded['https://cloaked-kit.top/'].mobile_html == KIT and loaded['https://cloaked-kit.top/'].alive
    assert loaded['https://old.example/'].mobile_status is None
    assert store.stats()['phishing_alive'] == 1


def test_evaluation_scores_a_cloaked_sample_from_its_mobile_view():
    s = Sample('https://cloaked-kit.top/', 1, 'openphish', '2026-12-09T00:00:00+00:00', 200, 'https://cloaked-kit.top/', DECOY,
               mobile_status=200, mobile_final_url='https://cloaked-kit.top/', mobile_html=KIT)
    assert {'cloaking', 'brand_login_offsite'} <= {x.code for x in evaluate.signals_for(s)}
    old = Sample('https://old-kit.top/', 1, 'openphish', '2026-12-01T00:00:00+00:00', 200, 'https://old-kit.top/', DECOY)
    assert 'cloaking' not in {x.code for x in evaluate.signals_for(old)}


def test_cloaking_metrics_show_how_many_blank_pages_the_mobile_view_reveals():
    def s(url, desktop, mobile, status=200):
        return Sample(url, 1, 'openphish', '2026-12-09T00:00:00+00:00', status, url, desktop,
                      mobile_status=200, mobile_final_url=url, mobile_html=mobile)
    rows = [s('https://a.top/', DECOY, KIT), s('https://b.top/', DECOY, DECOY), s('https://c.top/', KIT, KIT),
            s('https://d.top/', '', KIT, status=403)]
    m = metrics.cloaking(rows)
    assert m == {'phishing_with_both_views': 4, 'blank_on_desktop': 3, 'revealed_by_mobile': 2,
                 'blank_share_desktop': 0.75, 'blank_share_after_mobile': 0.25}


# ── browser profile ──────────────────────────────────────────────────

def test_mobile_capture_profile_is_a_turkish_phone_and_keeps_the_guards():
    options, headers, stealth = profile_options('mobile_tr')
    assert options['is_mobile'] and options['has_touch'] and options['locale'] == 'tr-TR'
    assert options['timezone_id'] == 'Europe/Istanbul' and options['viewport']['width'] < 500
    assert headers['Accept-Language'].startswith('tr-TR') and 'iPhone' in headers['User-Agent']
    assert 'webdriver' in stealth
    assert profile_options('desktop')[2] == ''
    with pytest.raises(ValueError):
        profile_options('anything-else')
