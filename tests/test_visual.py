"""Issue #9: perceptual hashes, visual brand references and the visual_brand signal."""
import io
import json

import pytest
from PIL import Image, ImageDraw

from app import cli
from modules.dataset import collect
from modules.dataset import visual as dataset_visual
from modules.dataset.store import Sample, Store
from modules.engine import browser, visual
from modules.engine import score as engine
from modules.engine.page_signals import Page
from modules.engine.signals import parse


def png(img, fmt='PNG', **kw) -> bytes:
    buf = io.BytesIO()
    img.save(buf, fmt, **kw)
    return buf.getvalue()


def login_page(header=(0, 120, 90), accent=(0, 160, 120), w=1280, h=800, box_x=440) -> Image.Image:
    img = Image.new('RGB', (w, h), (245, 245, 245))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, w, 90], fill=header)
    d.rectangle([40, 25, 220, 65], fill=(255, 255, 255))
    d.rectangle([box_x, 200, box_x + 400, 560], fill=(255, 255, 255), outline=(200, 200, 200))
    for y in (260, 340):
        d.rectangle([box_x + 30, y, box_x + 370, y + 44], outline=(160, 160, 160))
    d.rectangle([box_x + 30, 440, box_x + 370, 490], fill=accent)
    return img


def logo(colour=(0, 120, 90)) -> Image.Image:
    img = Image.new('RGBA', (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse([4, 4, 60, 60], fill=colour + (255,))
    d.polygon([(20, 44), (32, 14), (44, 44)], fill=(255, 255, 255, 255))
    return img


def other_logo() -> Image.Image:
    img = Image.new('RGB', (64, 64), (255, 255, 255))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, 31, 63], fill=(200, 20, 30))
    d.rectangle([40, 10, 60, 30], fill=(20, 20, 200))
    return img


# ── hashing ──────────────────────────────────────────────────────────

def test_page_hash_survives_jpeg_and_resizing():
    a = visual.hash_image(png(login_page()), colours=True)
    b = visual.hash_image(png(login_page().resize((1024, 640)), 'JPEG', quality=60), colours=True)
    assert a and b
    assert visual.hamming(a.phash, b.phash) <= visual.PAGE_HAMMING
    assert visual.colour_distance(a.colours, b.colours) <= visual.PAGE_COLOUR


def test_another_brands_colours_or_layout_do_not_match():
    a = visual.hash_image(png(login_page()), colours=True)
    red = visual.hash_image(png(login_page(header=(200, 20, 30), accent=(220, 30, 40))), colours=True)
    moved = visual.hash_image(png(login_page(box_x=60)), colours=True)
    assert a and red and moved
    ref = [visual.Ref('Garanti BBVA', 'page', a)]
    assert visual.match(visual.VisualInfo(shot=red), ref) is None
    assert visual.match(visual.VisualInfo(shot=moved), ref) is None
    assert visual.match(visual.VisualInfo(shot=a), ref) is not None


def test_icon_hash_survives_reencoding_and_transparency():
    a = visual.hash_image(png(logo()))
    b = visual.hash_image(png(logo().resize((32, 32)).convert('RGBA'), 'ICO'))
    c = visual.hash_image(png(other_logo()))
    assert a and b and c
    assert visual.hamming(a.phash, b.phash) <= visual.ICON_HAMMING
    assert visual.hamming(a.phash, c.phash) > visual.ICON_HAMMING


def test_flat_tiny_and_broken_images_are_no_evidence():
    assert visual.hash_image(png(Image.new('RGB', (64, 64), (255, 255, 255)))) is None
    assert visual.hash_image(png(Image.new('RGB', (4, 4), (0, 0, 0)))) is None
    assert visual.hash_image(b'<html>not an image</html>') is None


def test_hashes_round_trip_as_hex():
    h = visual.Hash(0xF00DFACE12345678, [0.1, 0.2])
    info = visual.VisualInfo([h], h)
    back = visual.VisualInfo.from_dict(json.loads(json.dumps(info.to_dict())))
    assert back.icons[0].phash == h.phash and back.shot is not None and back.shot.colours == [0.1, 0.2]
    assert visual.VisualInfo.from_dict(None).icons == []


# ── page images ──────────────────────────────────────────────────────

def test_image_urls_are_icons_then_logos_resolved_and_capped():
    html = ('<link rel="shortcut icon" href="/fav.png"><link rel="apple-touch-icon" href="https://cdn.x/t.png">'
            '<link rel="stylesheet" href="/a.css"><img src="img/bank-logo.svg"><img src="photo.jpg" alt="Logo">'
            '<img src="banner.jpg"><img src="data:image/png;base64,xx" class="logo">')
    urls = visual.image_urls(Page('https://kit.top/login/index.html', 200, html))
    assert urls == ['https://kit.top/fav.png', 'https://cdn.x/t.png', 'https://kit.top/login/img/bank-logo.svg', 'https://kit.top/login/photo.jpg']


def test_pages_without_declared_icons_fall_back_to_favicon_ico():
    assert visual.image_urls(Page('https://kit.top/a/b', 200, '<p>x</p>')) == ['https://kit.top/favicon.ico']


def test_page_icons_hashes_what_fetches_and_skips_failures():
    page = Page('https://kit.top/', 200, '<link rel="icon" href="/f.png"><img src="/logo.png"><img class="brand-logo" src="/x.png">')
    bodies = {'https://kit.top/f.png': png(logo()), 'https://kit.top/logo.png': None, 'https://kit.top/x.png': b'junk'}
    icons = visual.page_icons(page, bodies.get)
    assert len(icons) == 1


# ── signal ───────────────────────────────────────────────────────────

def _refs(tmp_path=None):
    refs = [visual.Ref('Garanti BBVA', 'page', visual.hash_image(png(login_page()), colours=True)),
            visual.Ref('Garanti BBVA', 'icon', visual.hash_image(png(logo())))]
    visual.REFS_FILE.parent.mkdir(parents=True, exist_ok=True)
    visual.REFS_FILE.write_text(json.dumps({'refs': [r.to_dict() for r in refs]}))
    return refs


def test_lookalike_page_on_another_domain_is_flagged():
    _refs()
    shot = visual.hash_image(png(login_page(), 'JPEG', quality=70), colours=True)
    signals = visual.visual_signals(parse('https://hesap-dogrula.top/'), visual.VisualInfo(shot=shot))
    assert [s.code for s in signals] == ['visual_brand'] and signals[0].group == 'brand'
    assert 'görsel olarak Garanti BBVA giriş sayfasına benziyor' in signals[0].reason


def test_copied_logo_is_flagged_with_its_own_reason():
    _refs()
    icon = visual.hash_image(png(logo().resize((48, 48))))
    signals = visual.visual_signals(parse('https://bonus-puan.top/'), visual.VisualInfo(icons=[icon]))
    assert 'logosunu/simgesini kullanıyor' in signals[0].reason


def test_the_brand_on_its_own_domain_and_unknown_looks_are_quiet():
    _refs()
    shot = visual.hash_image(png(login_page()), colours=True)
    assert visual.visual_signals(parse('https://sube.garantibbva.com.tr/'), visual.VisualInfo(shot=shot)) == []
    assert visual.visual_signals(parse('https://kit.top/'), visual.VisualInfo(icons=[visual.hash_image(png(other_logo()))])) == []
    assert visual.visual_signals(parse('https://kit.top/'), None) == []


def test_no_reference_file_means_no_signal():
    shot = visual.hash_image(png(login_page()), colours=True)
    assert visual.references() == []
    assert visual.visual_signals(parse('https://kit.top/'), visual.VisualInfo(shot=shot)) == []


def test_engine_runs_the_visual_lookup_beside_rdap():
    _refs()
    seen = []
    icon = visual.hash_image(png(logo()))
    _, signals, _, _ = engine.collect_url('https://bonus-puan.top/', fetch=lambda u: Page(u, 200, '<p>' + 'x' * 300 + '</p>'),
                                          rdap=lambda r: None, visual=lambda p: seen.append(p.url) or visual.VisualInfo([icon]))
    assert seen == ['https://bonus-puan.top/'] and 'visual_brand' in {s.code for s in signals}


def test_stub_fetchers_never_fetch_images_and_failures_are_silent(monkeypatch):
    monkeypatch.setattr(engine, 'live_visual', lambda p: (_ for _ in ()).throw(AssertionError('network')))
    engine.collect_url('https://kit.top/', fetch=lambda u: Page(u, 200, '<p>x</p>'), rdap=lambda r: None)
    _, signals, _, _ = engine.collect_url('https://kit.top/', fetch=lambda u: Page(u, 200, '<p>x</p>'), rdap=lambda r: None,
                                          visual=lambda p: (_ for _ in ()).throw(RuntimeError('boom')))
    assert 'visual_brand' not in {s.code for s in signals}


# ── references and dataset ───────────────────────────────────────────

def test_ambiguous_references_are_pruned():
    page = visual.hash_image(png(login_page()), colours=True)
    icon, red = visual.hash_image(png(logo())), visual.hash_image(png(other_logo()))
    refs = [visual.Ref('Garanti BBVA', 'page', page), visual.Ref('Akbank', 'page', page),     # same look, two brands
            visual.Ref('Garanti BBVA', 'icon', icon), visual.Ref('Garanti BBVA', 'icon', icon),  # duplicate
            visual.Ref('Akbank', 'icon', red)]
    legit = [('https://kirmizi-dukkan.com/', visual.VisualInfo(icons=[red])),       # a generic icon on an unrelated site
             ('https://www.garantibbva.com.tr/', visual.VisualInfo(icons=[icon]))]  # the brand's own site is fine
    kept, dropped = dataset_visual.prune(refs, legit)
    assert [(r.brand, r.kind) for r in kept] == [('Garanti BBVA', 'icon')]
    assert dropped == {'shared_between_brands': 2, 'seen_on_legit_pages': 1}


def test_build_refs_maps_login_pages_to_brands_and_writes_hashes_only(tmp_path):
    pages = {'https://sube.garantibbva.com.tr/isube/login': '<link rel="icon" href="/g.png">',
             'https://www.akbank.com/giris': '<img src="/akbank-logo.png">',
             'https://unknown-site.com/login': '<p>x</p>'}
    images = {'https://sube.garantibbva.com.tr/g.png': png(logo()), 'https://www.akbank.com/akbank-logo.png': png(other_logo())}
    looks = {'https://sube.garantibbva.com.tr/isube/login': login_page(), 'https://www.akbank.com/giris': login_page(header=(200, 20, 30))}
    out = dataset_visual.build_refs(Store(tmp_path / 'ds'), list(pages), fetch=lambda u: Page(u, 200, pages[u]),
                                    shoot=lambda u, profile: png(looks[u]), fetch_image=images.get)
    assert out['pages'] == 2 and out['brands'] == 2 and out['icon'] == 2
    assert out['page'] == 2, 'desktop and mobile shots of one page collapse to one reference'
    assert out['seconds_icons'] is not None and out['seconds_screenshot'] is not None
    data = json.loads(visual.REFS_FILE.read_text())
    assert {r['brand'] for r in data['refs']} == {'Garanti BBVA', 'Akbank'}
    assert all(set(r) == {'brand', 'kind', 'phash', 'colours', 'source'} for r in data['refs'])
    assert len(visual.REFS_FILE.read_bytes()) < 20_000, 'hashes, not images'


def test_adding_some_brands_keeps_the_other_references(tmp_path):
    def build(url, look, **kw):
        return dataset_visual.build_refs(Store(tmp_path / 'ds'), [url], fetch=lambda u: None, shoot=lambda u, p: png(look), **kw)
    build('https://www.akbank.com/giris', login_page(header=(200, 20, 30)))
    out = build('https://sube.garantibbva.com.tr/isube/login', login_page(), add=True, profiles=('mobile_tr',))
    refs = json.loads(visual.REFS_FILE.read_text())['refs']
    assert {r['brand'] for r in refs} == {'Akbank', 'Garanti BBVA'} and out['refs'] == 2
    again = build('https://sube.garantibbva.com.tr/isube/login', login_page(accent=(10, 200, 90)), add=True, profiles=('mobile_tr',))
    assert again['refs'] == 2, 'a page captured again replaces its old reference'


def test_pages_of_takes_names_and_domains():
    pages = dataset_visual.pages_of(['netflix', ' garantibbva.com.tr '])
    assert 'https://www.netflix.com/login' in pages and all('netflix' in u or 'garanti' in u for u in pages)
    with pytest.raises(ValueError):
        dataset_visual.pages_of(['olmayan marka'])


def test_samples_keep_visual_hashes_and_evaluation_uses_them(tmp_path):
    _refs()
    store = Store(tmp_path / 'ds')
    url = 'https://bonus-puan.top/'
    s = Sample(url, 1, 'openphish', '2026-12-09T00:00:00+00:00', 200, url, '<p>' + 'x' * 300 + '</p>',
               visual=visual.VisualInfo([visual.hash_image(png(logo()))]).to_dict())
    store.add(s)
    loaded = next(store.load())
    assert loaded.visual is not None and len(loaded.visual['icons']) == 1
    from modules.dataset import evaluate
    assert 'visual_brand' in {x.code for x in evaluate.signals_for(loaded)}


def test_capture_hashes_icons_and_the_screenshot(tmp_path, monkeypatch):
    html = '<link rel="icon" href="/f.png">' + '<p>x</p>' * 50
    monkeypatch.setattr(collect, 'fetch_page', lambda url, headers=None: Page(url, 200, html))
    monkeypatch.setattr(collect, 'fetch_mobile_page', lambda url: None)
    monkeypatch.setattr(collect, 'domain_created', lambda r: None)
    monkeypatch.setattr(collect, 'live_network', lambda t: None)
    monkeypatch.setattr(visual, 'fetch_image', lambda u: png(logo()))
    s = collect.snapshot('https://bonus-puan.top/', 1, 'openphish')
    assert s.visual is not None and len(s.visual['icons']) == 1
    store = Store(tmp_path / 'ds')
    store.shot_path(s.key).write_bytes(png(login_page()))
    collect.shot_hash(store, s)
    assert s.visual['shot'] is not None and len(s.visual['icons']) == 1


def test_backfill_hashes_older_samples(tmp_path):
    store = Store(tmp_path / 'ds')
    url = 'https://old-kit.top/'
    store.add(Sample(url, 1, 'openphish', '2026-12-01T00:00:00+00:00', 200, url, '<link rel="icon" href="/i.png">' + 'x' * 300))
    store.shot_path(next(store.load()).key).write_bytes(png(login_page()))
    assert dataset_visual.backfill(store, fetch_image=lambda u: png(logo())) == 1
    v = next(store.load()).visual
    assert v is not None and len(v['icons']) == 1 and v['shot'] is not None
    assert dataset_visual.backfill(store) == 0, 'done once'


@pytest.mark.parametrize('command', ['brand-refs', 'dataset-visual'])
def test_cli_commands(command, monkeypatch, capsys):
    monkeypatch.setattr(dataset_visual, 'build_refs', lambda: {'refs': 3})
    monkeypatch.setattr(dataset_visual, 'backfill', lambda store: 2)
    assert cli.main([command]) == 0
    out = capsys.readouterr().out
    assert ('"refs": 3' in out) if command == 'brand-refs' else ('2 örneğe' in out)


def test_screenshot_passes_the_renderer_a_valid_identity(monkeypatch):
    from types import SimpleNamespace
    seen = {}

    def fake_run(argv, **kw):
        token = argv[4]
        seen['token'] = token
        from pathlib import Path
        Path(kw['env']['CRAWLER_DATA_DIR'], token + '.png').write_bytes(png(login_page()))
        return SimpleNamespace(returncode=0, stdout=json.dumps({'screenshot': token + '.png'}))
    monkeypatch.setattr(browser.subprocess, 'run', fake_run)
    data = visual.screenshot('https://kit.top/', 'mobile_tr')
    assert data and seen['token'].isalnum() and len(seen['token']) == 32


# ── clone looks learned from the dataset ─────────────────────────────

RED = dict(header=(200, 10, 20), accent=(229, 9, 20), box_x=200)


def _clone(url, title='Netflix Giriş', shot=None, icons=(), label=1):
    info = visual.VisualInfo(list(icons), shot)
    html = f'<title>{title}</title><form><input type="password" name="pw"></form>' + 'x' * 300
    return Sample(url, label, 'openphish' if label else 'tranco', '2026-12-09T00:00:00+00:00', 200, url, html,
                  visual=info.to_dict())


def _red_shot():
    return visual.hash_image(png(login_page(**RED), 'JPEG', quality=80), colours=True)


def test_a_clone_look_on_two_unrelated_domains_is_learned():
    shot = _red_shot()
    refs = dataset_visual.learn([_clone('https://netflix-odeme.top/', shot=shot),
                                 _clone('https://hesap-netflix.xyz/', shot=shot)])
    assert [(r.brand, r.kind) for r in refs] == [('Netflix', 'page')] and refs[0].source == 'phishing-clones:2'
    # One domain is not enough: it could be a single site's own design.
    assert dataset_visual.learn([_clone('https://netflix-odeme.top/', shot=shot)]) == []


def test_a_hosting_platform_default_icon_never_becomes_a_brand():
    blogger = visual.hash_image(png(other_logo()))
    samples = [_clone(f'https://facebook-{i}.blogspot.com/', 'Facebook', icons=[blogger]) for i in range(6)]
    assert dataset_visual.learn(samples) == [], 'every page is on blogspot.com: one registrable'


def test_looks_shared_with_another_brand_or_a_legit_page_are_dropped():
    shot = _red_shot()
    clones = [_clone('https://netflix-odeme.top/', shot=shot), _clone('https://hesap-netflix.xyz/', shot=shot)]
    assert dataset_visual.learn(clones + [_clone('https://spotify-premium.top/', 'Spotify', shot=shot)]) == []
    legit = _clone('https://news.example/', 'Haberler', shot=shot, label=0)
    assert dataset_visual.learn(clones + [legit]) == []
    # The brand's own page looking the same is expected, not a reason to drop.
    own = _clone('https://www.netflix.com/login', shot=shot, label=0)
    assert len(dataset_visual.learn(clones + [own])) == 1


def test_learned_looks_flag_new_clones_but_not_the_brand():
    shot = _red_shot()
    refs = dataset_visual.learn([_clone('https://netflix-odeme.top/', shot=shot), _clone('https://hesap-netflix.xyz/', shot=shot)])
    info = visual.VisualInfo(shot=visual.hash_image(png(login_page(**RED)), colours=True))
    assert visual.visual_signals(parse('https://yeni-kit.click/'), info) == [], 'nothing learned on disk yet'
    with visual.using(refs):
        assert [s.code for s in visual.visual_signals(parse('https://yeni-kit.click/'), info)] == ['visual_brand']
        assert visual.visual_signals(parse('https://www.netflix.com/'), info) == []
    visual.LEARNED_FILE.parent.mkdir(parents=True, exist_ok=True)
    visual.LEARNED_FILE.write_text(json.dumps({'refs': [r.to_dict() for r in refs]}))
    assert visual.visual_signals(parse('https://yeni-kit.click/'), info)
    visual.LEARNED_FILE.write_text('not json')
    assert visual.learned() == []


def test_build_learned_and_measure(tmp_path):
    store = Store(tmp_path / 'ds')
    shot = _red_shot()
    for i in range(8):
        store.add(_clone(f'https://netflix-{i}-giris.top/', shot=shot))
    store.add(_clone('https://news.example/', 'Haberler', label=0))
    out = dataset_visual.build_learned(store)
    assert out['refs'] == 1 and out['page'] == 1 and visual.LEARNED_FILE.exists()
    m = dataset_visual.measure(store)
    parts = [m['tune'], m['held_out']]
    assert sum(p['impersonating'] for p in parts) == 8 and sum(p['legit_false_alarms'] for p in parts) == 0
    assert sum(p['login_clones'] for p in parts) == 8
    assert all(p['coverage'] is None or 0 <= p['coverage'] <= 1 for p in parts)


def test_impersonated_ignores_the_brand_itself_and_unreferenced_brands():
    s = _clone('https://netflix-odeme.top/')
    assert dataset_visual.impersonated(s, {'Netflix'}).name == 'Netflix'
    assert dataset_visual.impersonated(s, {'Garanti BBVA'}) is None
    assert dataset_visual.impersonated(_clone('https://www.netflix.com/'), {'Netflix'}) is None


def test_evaluation_learns_clone_looks_from_the_tuning_half_only(tmp_path, monkeypatch):
    from modules.dataset import evaluate
    seen = []
    monkeypatch.setattr(dataset_visual, 'learn', lambda samples: seen.append([s.url for s in samples]) or [])
    store = Store(tmp_path / 'ds')
    for i in range(6):
        store.add(_clone(f'https://netflix-{i}-giris.top/'))
    result = evaluate.run(store, record=False)
    assert result['visual_clone_looks'] == 0
    assert seen and all(not evaluate.held_out(u) for u in seen[0])


@pytest.mark.parametrize('flag,expected', [('--learn', '"refs": 4'), ('--measure', '"coverage": 0.5')])
def test_cli_visual_learn_and_measure(flag, expected, monkeypatch, capsys):
    monkeypatch.setattr(dataset_visual, 'build_learned', lambda store: {'refs': 4})
    monkeypatch.setattr(dataset_visual, 'measure', lambda store: {'coverage': 0.5})
    assert cli.main(['dataset-visual', flag]) == 0
    assert expected in capsys.readouterr().out


def test_missing_shots_retakes_only_fresh_live_samples(tmp_path):
    from datetime import UTC, datetime
    store = Store(tmp_path / 'ds')
    html = '<p>' + 'x' * 300 + '</p>'
    fresh = Sample('https://fresh-kit.top/', 1, 'openphish', '2026-12-09T20:00:00+00:00', 200, 'https://fresh-kit.top/', html,
                   visual=visual.VisualInfo().to_dict())
    old = Sample('https://old-kit.top/', 1, 'openphish', '2026-12-01T00:00:00+00:00', 200, 'https://old-kit.top/', html)
    for s in (fresh, old):
        store.add(s)
    shot = []

    def shoot(st, key, url, profile):
        shot.append(url)
        st.shot_path(key).write_bytes(png(login_page()))
        return True
    now = datetime(2026, 12, 9, 23, tzinfo=UTC)
    assert collect.missing_shots(store, now=now, shoot=shoot) == 1 and shot == ['https://fresh-kit.top/']
    got = {s.url: s for s in store.load()}
    assert got['https://fresh-kit.top/'].screenshot and got['https://fresh-kit.top/'].visual['shot'] is not None
    assert not got['https://old-kit.top/'].screenshot, 'its page may be a takedown notice by now'
    assert collect.missing_shots(store, now=now, shoot=shoot) == 0, 'done once'


def test_only_brand_reference_shots_of_official_domains_skip_robots(monkeypatch):
    from types import SimpleNamespace

    from app.discovery import render
    assert render.ignores_robots('https://www.instagram.com/accounts/login/', 'brand_ref')
    assert not render.ignores_robots('https://www.instagram.com/accounts/login/', '')
    assert render.ignores_robots('https://instagram-giris.top/', 'user_check'), 'a person asked for this one page'
    assert not render.ignores_robots('https://instagram-giris.top/', ''), 'crawling obeys robots.txt'
    assert not render.ignores_robots('https://instagram-giris.top/', 'brand_ref'), 'never for a look-alike'
    assert not render.ignores_robots('https://x.vercel.app/', 'brand_ref'), 'never on shared hosting'
    seen = []

    def fake_run(argv, **kw):
        seen.append(argv[-1])
        return SimpleNamespace(returncode=0, stdout='{}')
    monkeypatch.setattr(browser.subprocess, 'run', fake_run)
    visual.screenshot('https://kit.top/')
    visual.screenshot('https://www.netflix.com/login', brand_ref=True)
    assert seen == ['', 'brand_ref']
    # Reference building asks for brand_ref shots by default.
    calls = []
    monkeypatch.setattr(visual, 'screenshot', lambda u, p, brand_ref=False: calls.append(brand_ref) or None)
    dataset_visual.collect_refs(['https://www.netflix.com/login'], fetch=lambda u: None)
    assert calls and all(calls)


def test_brand_reference_captures_get_roomier_limits_only_on_official_domains():
    import inspect

    from app.discovery import render
    src = inspect.getsource(render.capture)
    assert "roomy = skip_robots and mode == 'brand_ref'" in src
    assert 'if roomy else (60, 8_000_000, 500_000, 3, 1_000_000)' in src, 'unknown pages, user checks included, keep the tight limits'
