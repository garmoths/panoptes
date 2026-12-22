"""Panoptes retrains itself from lists on disk and keeps a model only if it wins (modules/dataset/self_learning.py)."""
from datetime import UTC, datetime, timedelta

import pytest

from modules.dataset import honest_pages, sources, tasks
from modules.dataset import self_learning as learning
from modules.dataset.store import Sample, Store
from modules.engine import feeds, score, url_model
from modules.engine.chain import combine
from modules.engine.page_signals import Page
from modules.engine.signals import Signal, parse
from modules.engine.url_model import UrlModel

WORDS = 'mavi orman kitap deniz yayla ekmek cicek bahce spor muzik tarih resim okul kalem masa pencere'.split()


@pytest.fixture
def lists(monkeypatch):
    """A new habit no rule knows: hosts that end in 'zqx'. Honest sites are ordinary words."""
    monkeypatch.setattr(learning, 'MIN_SITES', 50)
    feeds.FEED_DIR.mkdir(parents=True)
    pairs = [f'{a}{b}{i}' for i, (a, b) in enumerate((a, b) for a in WORDS for b in WORDS)]
    (feeds.FEED_DIR / 'phishtank.txt').write_text('\n'.join(f'https://{p}zqx.com/a' for p in pairs))
    sources.TRANCO_CACHE.parent.mkdir(parents=True, exist_ok=True)
    sources.TRANCO_CACHE.write_text('\n'.join(f'{p}.com' for p in pairs))


def sample(url, label):
    return Sample(url=url, label=label, source='phishtank' if label else 'tranco', captured_at='2026-12-09T00:00:00+00:00', status=200,
                  html='<html><title>Sayfa</title><p>Merhaba dünya, burası bir sayfa.</p></html>', final_url=url)


def test_a_new_habit_is_learned_without_a_rule(lists):
    model = learning.train([])
    assert model is not None and model.meta['unseen_detection']['0.005'] > 0.9
    with url_model.using(model):
        found = url_model.address_signals(parse('https://tamamenyenizqx.com/a'))
        assert [s.code for s in found] == ['url_model'] and score.level_for(score.squash(found[0].weight)) == 'suspicious'
        assert url_model.address_signals(parse('https://bahcekitap.com/')) == []


def test_training_is_repeatable_and_never_sees_the_test_sites(lists):
    tested = 'https://mavimavi0zqx.com/a'
    a, b = learning.train([sample(tested, 1)]), learning.train([sample(tested, 1)])
    assert (a.weights == b.weights).all() and a.limits == b.limits
    assert a.meta['phishing'] == learning.train([]).meta['phishing'] - 1


def test_too_little_data_teaches_nothing():
    assert learning.train([]) is None


def test_trusted_sites_on_a_list_are_not_learned(lists):
    path = feeds.FEED_DIR / 'phishtank.txt'
    path.write_text(path.read_text() + '\nhttps://www.google.com/x\nhttps://bit.ly/abc\n')
    assert not {'google.com', 'bit.ly'} & set(learning.phishing_urls())


def rates(d30, fp30, d60, fp60=0.0):
    return {'detection_30': d30, 'false_positive_30': fp30, 'detection_60': d60, 'false_positive_60': fp60}


@pytest.mark.parametrize('scores,winner', [
    ({'none': rates(.90, .02, .80), 'new': rates(.95, .02, .90)}, 'new'),
    ({'none': rates(.90, .02, .80), 'new': rates(.99, .03, .99)}, 'none'),                                          # more false alarms never win
    ({'none': rates(.90, .02, .80), 'current': rates(.95, .02, .9), 'new': rates(.93, .02, .85)}, 'current'),
    ({'none': rates(.90, .02, .80), 'current': rates(.80, .02, .7), 'new': rates(.85, .02, .75)}, 'none'),          # a model gone bad is dropped
    ({'none': rates(.90, .02, .80), 'current': rates(.95, .02, .9), 'new': rates(.95, .02, .9)}, 'current')])
def test_the_best_candidate_without_new_false_alarms_wins(scores, winner):
    assert learning.choose(scores) == winner


@pytest.mark.parametrize('winner', ['new', 'none'])
def test_a_run_installs_or_removes_the_model_and_is_recorded(lists, monkeypatch, winner):
    samples = [sample(f'https://deneme{i}{"zqx" if i % 2 else ""}.com/a', i % 2) for i in range(16)]
    monkeypatch.setattr('modules.dataset.evaluate.usable', lambda store: samples)
    monkeypatch.setattr(learning, 'choose', lambda scores: winner)
    learning.train([]).save()
    result = learning.run(Store())
    assert set(result['scores']) == {'none', 'current', 'new'}
    assert url_model.MODEL_FILE.exists() == (winner == 'new') == (url_model.load() is not None)
    assert learning.history()[-1]['winner'] == winner
    assert not learning.due() and learning.due(datetime.now(UTC) + timedelta(hours=21))
    assert 'Kullanılan' in learning.describe(result)


def test_the_job_can_be_switched_off(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(tasks, 'get_settings', lambda: SimpleNamespace(self_learning=False))
    monkeypatch.setattr(learning, 'run', lambda: pytest.fail('ran'))
    assert tasks.learn() is None


def everything_is_phishing():
    import numpy as np
    return UrlModel(np.zeros(url_model.SIZE), 9.0, [1.0, 0.5, 0.1])


def test_brands_trusted_sites_and_a_missing_or_broken_file_give_no_signal():
    assert url_model.address_signals(parse('https://herhangi.com/')) == []
    url_model.MODEL_FILE.parent.mkdir(parents=True, exist_ok=True)
    url_model.MODEL_FILE.write_bytes(b'bozuk')
    assert url_model.address_signals(parse('https://herhangi.com/')) == []
    with url_model.using(everything_is_phishing()):
        assert url_model.address_signals(parse('https://herhangi.com/'))
        assert url_model.address_signals(parse('https://aka.ms/abc')) == []
        _, signals, *_ = score.collect_url('https://www.garantibbva.com.tr/', fetch=lambda u: Page(u, 200, ''), rdap=lambda d: None)
        assert 'url_model' not in {s.code for s in signals}


def test_an_address_pattern_does_not_unlock_the_hosting_evidence():
    hosting = [Signal('shared_host', 18, 'x'), Signal('risky_hosting', 10, 'x'), Signal('url_model', 5, 'x')]
    assert score.level_for(score.squash(sum(s.weight for s in combine(hosting)))) != 'danger'


@pytest.mark.parametrize('blend,better,expected', [
    (0.25, rates(.95, .01, .80), True), (0.25, rates(.99, .03, .99), False), (0.25, rates(.95, .01, .60), False), (0.0, None, False)])
def test_the_page_model_is_kept_only_when_it_beats_the_rules(blend, better, expected):
    from types import SimpleNamespace

    from modules.dataset import model
    scores = {'0.0': rates(.90, .02, .80)} | ({str(blend): better} if better else {})
    assert model.helps(SimpleNamespace(blend=blend, meta={'blend_scores': scores})) is expected


def test_ordinary_small_sites_are_never_suspicious():
    """Village schools, food blogs, plain login pages: the exam every learned model has to pass too."""
    assert honest_pages.alarms() == []


def test_a_model_that_frightens_honest_sites_fails_the_exam():
    with url_model.using(everything_is_phishing()):
        assert honest_pages.alarms()
    base = rates(.90, .02, .80)
    assert learning.choose({'none': base | {'honest_alarms': 0}, 'new': rates(.99, .02, .99) | {'honest_alarms': 1}}) == 'none'


def test_the_page_model_cannot_raise_a_page_without_evidence():
    from modules.engine import model
    certain = model.Model(['forms'], [(0, 0.5, 9.0, 9.0)], 9.0, [0.0], (1.0, 0.0), 0.5, {})
    with model.using(certain):
        assert honest_pages.alarms() == []
        _, signals, *_ = score.collect_url('https://ptt-kargo-odeme.top/', fetch=lambda u: Page(u, 200, '<p>x</p>'), rdap=lambda d: None)
        assert any(s.code == 'ml_model' and s.weight > 0 for s in signals)


@pytest.mark.parametrize('url,flagged', [('https://webmail.kobi-firma.com.tr/', False), ('https://webmail-dogrula.com/', True), ('https://webmail.weebly.com/', True)])
def test_webmail_on_the_companys_own_domain_is_its_own(url, flagged):
    _, signals, *_ = score.collect_url(url, fetch=lambda u: None, rdap=lambda d: None)
    assert ('brand_in_host' in {s.code for s in signals}) is flagged
