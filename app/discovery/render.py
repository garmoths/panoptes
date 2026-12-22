"""Disposable browser capture. No forms, downloads, websocket or private-network access.

Two profiles: ``desktop`` (the crawler's own identity) and ``mobile_tr``, a Turkish iPhone
(Safari user agent, tr-TR, Istanbul time, touch, phone viewport, no ``navigator.webdriver``)
for kits that only show themselves to mobile visitors in Turkey. Both keep every guard:
forms cannot submit, downloads, websockets and private addresses stay blocked, and every
request still goes through the SSRF-safe client, sent with the profile's own headers.
"""
import contextlib
import json
import sys
import time
from pathlib import Path

from app.config import DATA_DIR, get_settings
from app.discovery.analysis import canonical_url
from app.discovery.transport import UA, robots_allows
from app.outbound import safe_get, safe_request


def detected_chromium() -> str:
    """The Chromium ./run.sh found on this machine, so commands run outside it use the same browser."""
    try:
        return (DATA_DIR / 'local' / 'chromium.path').read_text().strip()
    except OSError:
        return ''


def profile_options(profile):
    """(browser context options, request headers, extra init script) for a capture profile."""
    if profile == 'desktop':
        return {'user_agent': UA}, {'User-Agent': UA}, ''
    if profile == 'mobile_tr':
        from modules.engine.cloaking import MOBILE_HEADERS
        ua = MOBILE_HEADERS['User-Agent']
        options = {'user_agent': ua, 'viewport': {'width': 390, 'height': 844}, 'device_scale_factor': 3, 'is_mobile': True,
                   'has_touch': True, 'locale': 'tr-TR', 'timezone_id': 'Europe/Istanbul'}
        headers = {'User-Agent': ua, 'Accept-Language': MOBILE_HEADERS['Accept-Language']}
        return options, headers, "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
    raise ValueError('Unknown capture profile')


def ignores_robots(url, mode):
    """Two captures skip robots.txt; crawling and dataset collection always obey it.

    * ``user_check``: one page a person asked us to check. Like a browser, this is a visit on their
      behalf, and otherwise a single line in robots.txt would hide a phishing kit from the check.
    * ``brand_ref``: only on a brand's own official domain. Those login pages refuse crawlers, and
      one screenshot of each is what visual matching compares with.

    Every other guard (no forms, downloads, websockets or private addresses) still applies."""
    if mode == 'user_check':
        return True
    if mode != 'brand_ref':
        return False
    from modules.engine.signals import parse
    from modules.engine.url_signals import brand_owned
    return brand_owned(parse(url))


def wait_for_content(page, seconds=3.0):
    """Still a spinner: give the page a little longer to show a form or some text."""
    until = time.monotonic() + seconds
    with contextlib.suppress(Exception):   # the page may navigate away while we look
        # Locators, not wait_for_function: a page's own CSP blocks the latter.
        while time.monotonic() < until and not page.locator('input').count() and len(page.locator('body').inner_text(timeout=500).strip()) <= 40:
            page.wait_for_timeout(200)


def capture(url, token, exclusions, profile='desktop', mode=''):
    from playwright.sync_api import sync_playwright
    if not token.isalnum() or len(token) != 32:
        raise ValueError('Invalid capture identity')
    skip_robots = ignores_robots(url, mode)
    roomy = skip_robots and mode == 'brand_ref'
    # Big brand login pages load megabytes of script from their CDNs over many requests; the tight
    # limits are for unknown (possibly hostile) pages, so official brand pages get roomier ones.
    max_requests, max_total, max_item, item_timeout, max_html = \
        (150, 30_000_000, 4_000_000, 8, 4_000_000) if roomy else (60, 8_000_000, 500_000, 3, 1_000_000)
    options, request_headers, stealth = profile_options(profile)
    with sync_playwright() as p:
        executable = get_settings().chromium_path or detected_chromium()
        browser = p.chromium.launch(headless=True, executable_path=executable or None)
        context = browser.new_context(service_workers='block', accept_downloads=False, **options)
        if stealth:
            context.add_init_script(stealth)
        context.add_init_script("Object.defineProperty(window, 'RTCPeerConnection', {value: undefined}); Object.defineProperty(window, 'WebTransport', {value: undefined}); HTMLFormElement.prototype.submit = function(){}; HTMLFormElement.prototype.requestSubmit = function(){}; document.addEventListener('submit', e => e.preventDefault(), true);")
        count = 0
        total = 0
        # Heavy pages: stop loading more after a while and judge what has arrived, instead of losing the page.
        deadline = time.monotonic() + (60 if roomy else 10)
        robots_files = {}
        def robots_get(address, **kw):
            # One robots.txt per site and capture, not one per image and script.
            if address not in robots_files:
                robots_files[address] = safe_get(address, **kw)
            return robots_files[address]
        def guard(route):
            nonlocal count, total
            count += 1
            try:
                request = route.request
                _, host, _ = canonical_url(request.url)
                if url.startswith('https:') and request.url.startswith('http:'):
                    return route.abort()
                if time.monotonic() > deadline or count > max_requests or total > max_total or request.method not in ('GET', 'HEAD') or any(host == h or host.endswith('.' + h) for h in exclusions):
                    return route.abort()
                if request.resource_type in ('media', 'websocket', 'font'):
                    return route.abort()
                if not skip_robots and not robots_allows(request.url, robots_get):
                    return route.abort()
                response = safe_request(request.method, request.url, timeout=item_timeout, max_bytes=max_item,
                                        allow_redirects=False, headers=request_headers)
                total += len(response.content)
                headers = {k: v for k, v in response.headers.items() if k.lower() not in
                           ('content-length', 'content-encoding', 'transfer-encoding', 'set-cookie')}
                route.fulfill(status=response.status_code, headers=headers, body=response.content)
            except Exception:
                route.abort()
        context.route('**/*', guard)
        context.route_web_socket('**/*', lambda socket: socket.close())
        page = context.new_page()
        page.set_default_timeout(10000)
        try:
            response = page.goto(url, wait_until='domcontentloaded', timeout=70000 if roomy else 20000)
            if response is None or not 200 <= response.status < 300:
                return {}
            # Script-built pages (SPA phishing kits) draw after DOMContentLoaded: give them a moment.
            with contextlib.suppress(Exception):  # long-polling pages never go idle; capture what is there
                page.wait_for_load_state('networkidle', timeout=15000 if roomy else 4000)
            page.wait_for_timeout(5000 if roomy else 600)   # a reference must not show a loading screen
            wait_for_content(page)
            _, final_host, _ = canonical_url(page.url)
            if any(final_host == h or final_host.endswith('.' + h) for h in exclusions):
                return {}
            html = page.content()
            if len(html.encode()) > max_html:
                return {}
            screenshot = token + '.png'
            screenshot_file = Path(get_settings().crawler_data_dir) / screenshot
            page.screenshot(path=str(screenshot_file), full_page=False, timeout=5000)
            screenshot_file.chmod(0o600)
            return {'html': html, 'url': page.url, 'screenshot': screenshot, 'bytes': total}
        finally:
            browser.close()


if __name__ == '__main__':
    try:
        print(json.dumps(capture(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]), sys.argv[4] if len(sys.argv) > 4 else 'desktop',
                                 sys.argv[5] if len(sys.argv) > 5 else '')))
    except Exception:
        print('{}')
