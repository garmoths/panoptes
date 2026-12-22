"""Hidden destinations, link padding, Turkish imitations and the download budget."""
import pytest

from app import outbound
from modules.dataset import budget, collect, tasks
from modules.engine import feeds, score
from modules.engine.redirects import destination
from modules.engine.signals import extract_urls, parse
from modules.engine.url_signals import url_signals

BAD = 'https://garanti-giris-onay.top/login'
OFFLINE = {'fetch': lambda u: None, 'rdap': lambda d: None, 'use_lists': False}


def codes(url):
    return {s.code for s in url_signals(parse(url))}


@pytest.mark.parametrize('link', [
    f'https://www.google.com/url?q={BAD}&sa=D', 'https://www.google.com.tr/url?url=https%3A%2F%2Fgaranti-giris-onay.top%2Flogin',
    'https://www.google.com/amp/s/garanti-giris-onay.top/login', f'https://www.youtube.com/redirect?event=x&q={BAD}',
    f'https://l.facebook.com/l.php?u={BAD}', f'https://www.linkedin.com/redir/redirect?url={BAD}', f'https://vk.com/away.php?to={BAD}',
    'https://www.bing.com/ck/a?u=a1aHR0cHM6Ly9nYXJhbnRpLWdpcmlzLW9uYXkudG9wL2xvZ2lu',
    f'https://eur01.safelinks.protection.outlook.com/?url={BAD}', f'https://www.google.com/url?q=https://www.youtube.com/redirect?q={BAD}'])
def test_a_destination_hidden_behind_a_trusted_site_is_judged(link):
    assert destination(link) == BAD
    r = score.analyze_url(link, **OFFLINE)
    assert r.level == 'danger' and r.target == 'garanti-giris-onay.top' and 'hidden_destination' in {s['code'] for s in r.signals}


@pytest.mark.parametrize('link', [
    'https://www.google.com/search?q=https://garanti-giris-onay.top', 'https://accounts.google.com/signin?continue=https://mail.google.com/',
    'https://www.facebook.com/sharer/sharer.php?u=https://haber.example.com/', 'https://www.google.com/url?q=', 'https://github.com/a/b',
    'https://www.google.com/url?q=javascript:alert(1)', 'https://www.google.com/amp/s/', 'https://www.youtube.com/redirect?q=http://[bozuk'])
def test_ordinary_links_of_trusted_sites_are_left_alone(link):
    assert destination(link) == link
    assert score.analyze_url(link, **OFFLINE).level == 'safe'


def test_a_redirect_to_a_trusted_site_stays_safe():
    assert score.analyze_url('https://www.google.com/url?q=https://tr.wikipedia.org/wiki/Ankara', **OFFLINE).level == 'safe'


def test_harmless_links_in_front_do_not_hide_a_bad_one():
    opened = []
    text = 'Bilgi: https://ornek-bir.com https://ornek-iki.com https://ornek-uc.com https://wikipedia.org son adım ' + BAD
    r = score.analyze_text(text, 'sms', fetch=lambda u: opened.append(u), rdap=lambda d: None, use_lists=False)
    assert r.target == 'garanti-giris-onay.top' and r.level == 'danger' and len(opened) <= score.OPENED


def test_new_endings_without_http_are_found_but_sentences_are_not_links():
    assert extract_urls('Son gün: btcturk.digital ve etstur.help/kod, yeni.web.tr') == ['btcturk.digital', 'etstur.help/kod', 'yeni.web.tr']
    assert extract_urls('Eve geldi.de haber ver. Tamam.Son kez. dosya.zip ali@firma.com 12.30 v1.2') == []


@pytest.mark.parametrize('url', ['https://masaksorgusu.com/', 'https://hazinegov.com/', 'https://emaliye-ceza.org/', 'https://uyapportalvatandas.org/',
                                 'https://toki-basvuru.info/', 'https://mhrsgovvtrr.org/'])
def test_a_state_office_outside_gov_tr(url):
    assert codes(url) & {'fake_authority', 'brand_in_host'} and score.analyze_url(url, **OFFLINE).risk >= 30


@pytest.mark.parametrize('url', ['https://masak.hmb.gov.tr/', 'https://www.toki.gov.tr/basvuru', 'https://vergi.ankara.bel.tr/', 'https://usgovtrafficmanager.net/',
                                 'https://masakanresep.com/', 'https://tokidoki.it/', 'https://bilgi.edu.tr/', 'https://maliyet-hesaplama.com/',
                                 'https://destekyayinlari.com/', 'https://turkiyefinans.com.tr/'])
def test_ordinary_names_are_no_fake_office(url):
    assert not codes(url) & {'fake_authority', 'brand_in_host'}


def test_turkish_shops_are_known_and_their_own_sites_are_fine():
    assert 'brand_in_host' in codes('https://a101-indirim.com/') and 'brand_in_host' in codes('https://btcturk-cekilisi.com/')
    for own in ('https://www.a101.com.tr/', 'https://www.tkkoop.com.tr/', 'https://www.btcturk.com/', 'https://www.avis.com.tr/'):
        assert score.analyze_url(own, **OFFLINE).risk == 0


def test_a_free_name_is_suspicious_by_itself():
    r = score.analyze_url('https://gunluk-urunler.duckdns.org/', **OFFLINE)
    assert r.level == 'suspicious' and {s['code'] for s in r.signals} == {'free_name'}


# ── download budget ──────────────────────────────────────────────────

def test_collection_stops_at_the_budget(monkeypatch, tmp_path):
    from modules.dataset.store import Sample, Store
    fetched = []

    def snapshot(url, label, source):
        fetched.append(url)
        outbound.count_received(1_000_000)
        return Sample(url, label, source, '2026-12-22T00:00:00+00:00')
    monkeypatch.setattr(collect, 'snapshot', snapshot)
    monkeypatch.setattr(collect.sources, 'phishing_candidates', lambda: [(f'https://site{i}.example/', 'openphish') for i in range(100)])
    monkeypatch.setattr(collect.sources, 'legit_candidates', lambda: [])
    out = collect.run(100, 0, screenshots=False, store=Store(tmp_path), max_bytes=3_000_000)
    assert 3 <= out['captured'] == len(fetched) <= 3 + 16


def test_the_weekly_budget_is_shared_by_the_runs(monkeypatch):
    asked = []

    def run(*a, max_bytes, **k):
        asked.append(max_bytes)
        outbound.count_received(39_500_000)
        return {'captured': 1}
    monkeypatch.setattr(collect, 'run', run)
    monkeypatch.setattr(tasks.evaluate, 'run', lambda **k: {})
    assert tasks.collect_daily() and tasks.collect_daily() and tasks.collect_daily() is None
    assert asked == [40_000_000, 500_000] and budget.left(40) < 0


def test_big_lists_are_downloaded_once_a_day():
    assert len(feeds.due(24)) == 3
    feeds.FEED_DIR.mkdir(parents=True)
    for f in feeds.FEEDS:
        (feeds.FEED_DIR / f'{f.name}.txt').write_text('x')
    assert [f.name for f in feeds.due(24)] == ['openphish']


def test_turkish_phishing_gets_two_turns():
    rows = [(f'https://a{i}.example{i}.com/', s) for s in ('openphish', 'usom') for i in range(10 if s == 'openphish' else 0)] + [(f'https://b{i}.ornek{i}.com/', 'usom') for i in range(10)]
    picked = [s for _, s in collect.allocate(rows, set(), 6)]
    assert picked.count('usom') == 3 and picked[:3] == ['openphish', 'usom', 'usom']


@pytest.mark.parametrize(('chunked', 'packed', 'cost'), [(False, True, 300), (True, True, 1000), (True, False, 4000)])
def test_every_download_is_counted(chunked, packed, cost):
    class Response:
        headers = {'Content-Encoding': 'gzip'} if packed else {}

        def tell(self):
            return 0 if chunked else 300
    assert outbound._on_the_wire(Response(), 4000) == outbound.OVERHEAD + cost


@pytest.mark.parametrize(('url', 'title', 'fake'), [
    ('https://ornek-form.com/', 'T.C Hazine Ve Maliye Bakanlığı', True), ('https://ornek-form.com/', 'Merkezi Hekim Randevu Sistemi - Giriş', True),
    ('https://www.hmb.gov.tr/', 'T.C. Hazine ve Maliye Bakanlığı', False), ('https://haber.example.com/', 'Maliye Bakanlığı açıkladı: yeni vergi', False),
    ('https://ornekuni.edu.tr/', 'T.C. Örnek Üniversitesi Rektörlüğü Başkanlığı', False)])
def test_a_page_that_calls_itself_a_ministry(url, title, fake):
    from modules.engine.page_signals import Page
    page = Page(url, 200, f'<html><title>{title}</title><p>form</p></html>')
    _, signals, *_ = score.collect_url(url, fetch=lambda u: page, rdap=lambda d: None)
    assert ('fake_authority' in {s.code for s in signals}) is fake


def test_name_alikes_and_dead_pages_are_no_phishing_samples(tmp_path):
    from modules.dataset import evaluate, store
    from modules.dataset.store import Sample, Store
    store.DATASET_DIR.mkdir(parents=True, exist_ok=True)
    (store.DATASET_DIR / 'disputed.txt').write_text('# elle bakıldı\nDurust.example.com # aile\nexample.org\n')
    db = Store(tmp_path / 'ds')

    def add(url, final=None, status=200, html='<html>' + 'x' * 400):
        db.add(Sample(url=url, label=1, source='usom', captured_at='2026-12-22T00:00:00+00:00', status=status, html=html, final_url=final or url))
    add('https://www.example.org/')
    add('https://bos-sunucu.com/', final='https://bos-sunucu.com/login_up.php')
    add('https://varsayilan.net/', html="<title>Web Server's Default Page</title>" + 'x' * 400)
    add('https://gercek-oltalama.com/')
    assert [s.url for s in evaluate.usable(db)] == ['https://gercek-oltalama.com/']
