"""The guarded browser on a live check (modules/engine/browser.py) and the signals that came with it."""
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from modules.engine import browser
from modules.engine import score as engine
from modules.engine.browser import Rendered, screen_signals
from modules.engine.page_signals import Page, investment_signals
from modules.engine.signals import parse
from modules.engine.url_signals import url_signals

NOW = datetime.now(UTC)
SHELL = '<title>App</title><div id="root"></div><script src="/a.js"></script>'
KIT = '<title>Garanti BBVA Giriş</title><form><input type="password" name="sifre"></form>'


def run(url, page, seen, *, age=4000, **kw):
    lookup = seen if callable(seen) else (lambda _u: seen)
    _, signals, _, checked = engine.collect_url(url, fetch=lambda _u: page, rdap=lambda _d: NOW - timedelta(days=age), browser=lookup, **kw)
    return {s.code for s in signals}, engine.squash(sum(s.weight for s in signals)), checked


def test_script_built_kit_is_judged_on_what_it_draws():
    url = 'https://panel-ekran.com/'
    blind, before, _ = run(url, Page(url, 200, SHELL), None)
    codes, after, checked = run(url, Page(url, 200, SHELL), Rendered(url, KIT))
    assert before < 30 and 'brand_login_offsite' not in blind
    assert after >= 60 and 'brand_login_offsite' in codes and 'browser' in checked


def test_page_drawn_as_an_image_is_read_from_the_screen():
    url = 'https://panel-ekran.com/'
    codes, risk, _ = run(url, Page(url, 200, SHELL), Rendered(url, '<img src="a.png">', text='Garanti BBVA\nGiriş yap\nŞifre'))
    assert 'brand_on_screen' in codes and 30 <= risk < 60, 'words read by OCR alone never say dangerous'


@pytest.mark.parametrize('text', [
    'Garanti BBVA ile ödeme noktaları',                              # a brand, nothing asked
    'Giriş yap Şifre',                                               # a login, no brand
    'Garanti BBVA Akbank Yapı Kredi Ziraat Bankası Netflix giriş yap',   # a partner wall
    "We're moving. Log in on the new domain with your password. Signed up with Google? Continue with Google here first",
    'Garanti BBVA şifre ' + 'uzun bir haber metni ' * 40,
])
def test_ordinary_screens_are_not_flagged(text):
    assert screen_signals(parse('https://dukkan.com/'), None, text) == []


def test_brand_own_screen_is_never_flagged():
    assert screen_signals(parse('https://www.garantibbva.com.tr/'), None, 'Garanti BBVA giriş yap şifre') == []


def test_institutions_may_name_each_other_on_screen():
    text = 'e-Devlet Kapısı giriş yap şifre'
    assert screen_signals(parse('https://enabiz.gov.tr/'), None, text) == []
    assert screen_signals(parse('https://enabiz-gov.com/'), None, text)


def test_browser_is_skipped_when_the_verdict_is_settled_or_the_site_is_trusted():
    def boom(_url):
        raise AssertionError('opened')
    kit = 'https://garanti-giris.top/'
    assert run(kit, Page(kit, 200, KIT), boom, age=3)[1] >= 60
    own = 'https://www.garantibbva.com.tr/'
    assert 'browser' not in run(own, Page(own, 200, KIT), boom)[2]


def test_a_failing_or_stubbed_browser_never_breaks_the_check(monkeypatch):
    url = 'https://panel-ekran.com/'
    def boom(_url):
        raise RuntimeError('crashed')
    assert 'browser' not in run(url, Page(url, 200, SHELL), boom)[2]
    monkeypatch.setattr(engine.live, 'live_browser', lambda _u: (_ for _ in ()).throw(AssertionError('network')))
    engine.collect_url(url, fetch=lambda _u: Page(url, 200, SHELL), rdap=lambda _d: None)


def test_script_redirect_to_a_trusted_site_is_no_praise():
    url = 'https://panel-ekran.com/login'
    codes, _, _ = run(url, Page(url, 200, SHELL), Rendered('https://www.google.com/', '<title>Google</title>'))
    assert 'trusted_domain' not in codes and 'decoy_redirect' in codes


def test_one_capture_reads_robots_once_per_site():
    import inspect

    from app.discovery import render
    assert 'robots_allows(request.url, robots_get)' in inspect.getsource(render.capture)


def test_live_browser_can_be_switched_off(monkeypatch):
    opened = []
    monkeypatch.setattr(browser, 'render', lambda url, **kw: opened.append((url, kw['mode'])) or Rendered(url, '<p>x</p>'))
    monkeypatch.setenv('VISUAL_SCREENSHOTS', 'false')
    assert browser.live_browser('https://kit.top/') is None and opened == []
    monkeypatch.setenv('VISUAL_SCREENSHOTS', 'true')
    assert browser.live_browser('https://kit.top/').html == '<p>x</p>' and opened == [('https://kit.top/', 'user_check')]


BAIT = 'https://app-service-check-rinnovi.ornek.art/Mylogin/45cc037b5fc46a93c1'


def test_login_link_that_lands_on_an_unrelated_home_page():
    codes, risk, _ = run(BAIT, Page('https://ornek-finearts.com/', 200, '<title>Galeri</title><p>' + 'resim ' * 200), None)
    assert {'service_subdomain', 'token_path', 'bait_redirect'} <= codes and risk >= 60


def test_landing_on_a_trusted_home_page_does_not_clear_a_bait_link():
    codes, risk, _ = run(BAIT, Page('https://www.google.com/', 200, '<title>Google</title>'), None)
    assert 'trusted_domain' not in codes and risk >= 30


@pytest.mark.parametrize(('url', 'final'), [
    ('https://eski-ad.com/', 'https://yeni-ad.com/'),                   # a moved site
    ('https://eski-ad.com/login', 'https://yeni-ad.com/login'),         # a moved login page
    ('https://eski-ad.com/hakkimizda', 'https://yeni-ad.com/'),         # nothing login-like
])
def test_ordinary_moves_are_not_bait(url, final):
    assert 'bait_redirect' not in run(url, Page(final, 200, '<p>' + 'x ' * 400), None)[0]


def test_service_words_need_a_subdomain_and_a_pair():
    def codes(url):
        return {s.code for s in url_signals(parse(url))}
    assert 'service_subdomain' not in codes('https://support.ornek.com/')
    assert 'service_subdomain' not in codes('https://online-check.com/')
    assert 'service_subdomain' in codes('https://verify-account.ornek.com/')


def test_young_investment_site_is_suspicious():
    url = 'http://theaccessstockvest.example.com/'.replace('.example', '')
    assert run(url, Page(url, 200, '<p>x</p>'), None, age=330)[1] >= 30
    assert 'young_finance' not in run(url, Page(url, 200, ''), None, age=900)[0]
    assert 'young_finance' not in run('https://stockholm-gezi.com/', None, None, age=300)[0]


def test_investment_promises_need_two_kinds_and_an_asset():
    assert investment_signals('Crypto trading: guaranteed profit, choose an investment plan')
    assert not investment_signals('Yatırım planı ve günlük kazanç üzerine bir yazı')
    assert not investment_signals('Bitcoin fiyatı bugün yükseldi')


def test_landing_on_an_encyclopedia_or_search_page_is_hiding():
    codes, risk, _ = run('https://verify.ornek-magaza.com/', Page('https://www.wikipedia.org/', 200, '<title>Wikipedia</title>'), None)
    assert 'decoy_redirect' in codes and 'trusted_domain' not in codes and risk >= 30
    # A country domain of the same name and a shortened link are ordinary.
    assert 'decoy_redirect' not in run('https://google.pl/', Page('https://www.google.com/', 200, '<p>x</p>'), None)[0]
    assert 'decoy_redirect' not in run('https://bit.ly/abc', Page('https://www.google.com/', 200, '<p>x</p>'), None)[0]
    assert 'decoy_redirect' not in run('https://ornek.com/', Page('https://www.google.com/maps/place/x', 200, '<p>x</p>'), None)[0]


def test_a_brand_forwarding_its_spare_name_is_not_flagged():
    own = run('https://garantibva.com/', Page('https://www.garantibbva.com.tr/', 200, '<p>x</p>'), None)
    assert own[1] < 30
    lure = run('https://microsoft365-ornek.com/', Page('https://login.microsoftonline.com/common/oauth2/authorize', 200, '<p>x</p>'), None)
    assert lure[1] >= 60


def test_i_for_l_look_alike_and_misspelled_title():
    assert 'lookalike' in {s.code for s in url_signals(parse('https://robiox.com.gr/users/1'))}
    assert 'lookalike' not in {s.code for s in url_signals(parse('https://www.roblox.com/'))}
    url = 'https://rcornek.com/'
    page = '<title>{}</title><form><input type="password"></form>'
    assert 'brand_misspelled' in run(url, Page(url, 200, page.format('Mcrosoft Login')), None)[0]
    assert 'brand_misspelled' not in run(url, Page(url, 200, page.format('Üye girişi')), None)[0]


def test_wix_own_sign_in_is_not_a_customer_page():
    assert 'shared_host' not in {s.code for s in url_signals(parse('https://users.wix.com/signin'))}
    assert 'shared_host' in {s.code for s in url_signals(parse('https://kotu.wixsite.com/giris'))}


@pytest.mark.parametrize(('header', 'body', 'charset'), [
    ('text/html', '<title>Şifre girişi</title>', 'utf-8'),
    ('text/html', '<meta charset="windows-1254"><title>Şifre girişi</title>', 'windows-1254'),
    ('text/html; charset=iso-8859-9', '<title>Şifre girişi</title>', 'iso-8859-9'),
    ('text/html', '<meta charset="uydurma"><title>Şifre girişi</title>', 'utf-8'),
])
def test_turkish_letters_survive_a_missing_charset(header, body, charset):
    import requests
    r = requests.Response()
    r._content, r.headers['content-type'] = body.encode(charset), header
    r.encoding = requests.utils.get_encoding_from_headers(r.headers)
    assert 'Şifre girişi' in engine.page_text(r)


@pytest.mark.parametrize('texts,inputs,waited', [(['Loading...', 'Loading...', 'x' * 60], 0, 2), (['x' * 60], 0, 0), (['Loading...'], 1, 0)])
def test_a_loading_screen_gets_a_little_more_time(texts, inputs, waited):
    from app.discovery.render import wait_for_content
    left, waits = list(texts), []

    class Fake:
        def locator(self, what):
            return SimpleNamespace(count=lambda: inputs, inner_text=lambda timeout: left.pop(0))

        def wait_for_timeout(self, ms):
            waits.append(ms)
    wait_for_content(Fake())
    assert len(waits) == waited
