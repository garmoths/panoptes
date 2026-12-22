"""Source-code similarity: edited copies match, unrelated pages and site-builder themes do not."""
import json

from app.discovery.analysis import assess, extract
from modules.dataset import kits as dataset_kits
from modules.dataset import source_match as build
from modules.dataset.store import Sample
from modules.engine import score as engine
from modules.engine import source_match as sm
from modules.engine.page_signals import Page
from modules.engine.signals import parse


def kit(title='Hesap', extra='', head=''):
    rows = ''.join(f'<div class="step s-{c}"><label class="lbl {c}">{title}</label><span id="hint_{c}"></span></div>' for c in 'abcdefghijklmnop')
    return (f'<html><head><title>{title}</title>{head}</head><body><div class="wrap">{rows}{extra}'
            '<form action="/go"><input type="text" name="tckn"><input type="password" name="sifre"><button class="go">x</button></form></div></body></html>')


def shop():
    return '<html><body>' + ''.join(f'<article class="card {c}"><h3 class="t-{c}">Ürün</h3><img id="img-{c}"><p>9 TL</p></article>'
                                    for c in 'abcdefghijklmnop') + '</body></html>'


def sample(url, label, html, source='openphish'):
    return Sample(url, label, source, '2026-12-09T00:00:00+00:00', 200, url, html)


def test_an_edited_translated_copy_still_matches():
    known = [sm.Known(sm.sketch(kit()), sites=4)]
    copy = kit('Your account', extra='<p class="new">Added</p>')
    found = sm.match(copy, known)
    assert found and found[1] >= sm.SIMILAR
    assert sm.match(shop(), known) is None


def test_too_simple_pages_are_never_compared():
    assert sm.sketch('<html><body><form><input type="password"></form></body></html>') == []
    assert sm.sketch('') == [] and sm.similarity([], [1]) == 0


def test_the_signal_names_the_evidence_and_spares_the_brand_itself():
    page = kit()
    with sm.using([sm.Known(sm.sketch(page), sites=4)]):
        found = sm.source_signals(parse('https://yeni-site.top/'), page)
        assert [s.code for s in found] == ['source_clone'] and '4 oltalama sitesinde' in found[0].reason
        assert sm.source_signals(parse('https://www.garantibbva.com.tr/giris'), page) == []
    with sm.using([sm.Known(sm.sketch(page), brand='Garanti BBVA')]):
        found = sm.source_signals(parse('https://yeni-site.top/'), page)
        assert [s.code for s in found] == ['source_brand_copy'] and 'Garanti BBVA' in found[0].reason


def test_the_url_check_uses_it():
    page = kit()
    with sm.using([sm.Known(sm.sketch(page))]):
        r = engine.analyze_url('https://yeni-site.top/', fetch=lambda u: Page(u, 200, page), rdap=lambda _d: None, use_lists=False)
    assert 'source_clone' in [s['code'] for s in r.signals]


def test_references_skip_themes_and_copies_of_real_pages():
    theme = kit('blog', head='<link href="https://www.blogger.com/static/v1/widgets/a.css">')
    samples = [sample('https://a-kit.top/', 1, kit()), sample('https://b-kit.top/', 1, kit('Login')),
               sample('https://sahte.blogspot.com/', 1, theme), sample('https://redirected.top/', 1, shop()),
               sample('https://real-shop.example/', 0, shop(), 'tranco')]
    known = build.build(samples)
    assert [k.sites for k in known] == [2]


def test_builder_themes_are_not_kits():
    theme = kit('blog', head='<link href="https://www.blogger.com/static/v1/widgets/a.css">').replace('type="password" name="sifre"', 'type="text" name="q"').replace('tckn', 'ara')
    samples = [sample(f'https://sahte{i}.blogspot.com/', 1, theme) for i in range(5)]
    assert dataset_kits.build(samples).kits == []


def test_files_round_trip_and_broken_files_are_ignored(tmp_path, monkeypatch):
    path = tmp_path / 'index.json'
    path.write_text(sm.dump([sm.Known(sm.sketch(kit()), 3)]), encoding='utf-8')
    monkeypatch.setattr(sm, 'INDEX_FILE', path)
    assert sm.index()[0].sites == 3 and sm.match(kit())
    other = tmp_path / 'broken.json'
    other.write_text('{"pages": [{"x": 1}]}')
    monkeypatch.setattr(sm, 'INDEX_FILE', other)
    assert sm.index() == []


def test_brand_pages_come_from_real_login_samples_only():
    samples = [sample('https://www.garantibbva.com.tr/giris', 0, kit(), 'login'), sample('https://garanti.top/', 1, kit()),
               sample('https://unknown.example/login', 0, kit(), 'login')]
    assert [k.brand for k in build.brand_pages(samples)] == ['Garanti BBVA']


def test_the_crawler_reports_it_too():
    page = kit()
    with sm.using([sm.Known(sm.sketch(page), 2)]):
        features = extract(page, 'https://yeni-site.top/')
    assert features['source_match']['similarity'] == 1.0
    assert 'source_match' in [e['code'] for e in assess(features)['evidence']]
    json.dumps(features)
