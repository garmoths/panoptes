"""Bot walls: Cloudflare's phishing warning is evidence; a challenge only means we did not see the page."""
import pytest

from modules.engine import score as engine
from modules.engine import walls
from modules.engine.page_signals import Page
from modules.telegram_bot import reply_for

WARNING = '<html><head><title>Suspected Phishing | Cloudflare</title></head><body><form action="/cdn-cgi/phish-bypass"></form></body></html>'
CHALLENGE = '<html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={}</script></body></html>'
LOGIN = '<html><title>PayPal Login</title><body>PayPal<form><input type="password" name="pass"></form></body></html>'


def check(status, html, url='https://ornek-site.com/', **kw):
    return engine.analyze_url(url, fetch=lambda u: Page(u, status, html), rdap=lambda _d: None, use_lists=False, **kw)


def codes(r):
    return [s['code'] for s in r.signals]


def test_cloudflares_phishing_warning_is_strong_evidence():
    r = check(403, WARNING)
    assert 'cloudflare_warning' in codes(r) and r.level == 'danger'


@pytest.mark.parametrize('status,html', [(403, CHALLENGE), (200, CHALLENGE), (403, '<html>Forbidden</html>'), (503, '')])
def test_a_wall_is_no_evidence_but_never_a_clean_bill(status, html):
    r = check(status, html)
    assert r.blocked and r.reachable is False
    assert not [s for s in r.signals if s['weight'] > 0]
    assert 'content' not in r.checked
    text = reply_for(r)
    assert 'ekran görüntüsünü' in text


def test_a_real_page_that_loads_a_challenge_script_is_not_a_wall():
    page = Page('https://a.example/', 200, '<html><script src="https://px-captcha.example/x.js"></script><p>' + 'uzun metin ' * 200 + '</p></html>')
    assert not walls.is_blocked(page) and not walls.is_blocked(None)
    assert not walls.is_blocked(Page('https://a.example/', 404, 'yok'))


def test_a_page_the_browser_could_open_is_judged_normally():
    from modules.engine.browser import Rendered
    t, signals, page, checked = engine.collect_url(
        'https://ornek-site.com/', fetch=lambda u: Page(u, 403, CHALLENGE), rdap=lambda _d: None,
        browser=lambda u: Rendered(u, LOGIN))
    assert 'brand_login_offsite' in [s.code for s in signals] and 'content' in checked
    assert not walls.is_blocked(page)


def test_a_wall_seen_by_the_browser_stays_a_wall():
    from modules.engine.browser import Rendered
    _, signals, page, checked = engine.collect_url(
        'https://ornek-site.com/', fetch=lambda u: Page(u, 403, CHALLENGE), rdap=lambda _d: None,
        browser=lambda u: Rendered(u, CHALLENGE))
    assert walls.is_blocked(page) and 'content' not in checked and not [s for s in signals if s.weight > 0]
