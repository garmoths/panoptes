"""Wrong-verdict reports from the public page (issue #18)."""
import pytest
from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.models import AnalysisFeedback
from modules.dataset import collect, sources
from modules.engine import feedback

URL = '/api/v2/check/feedback'


@pytest.fixture(autouse=True)
def clean():
    def wipe():
        with SessionLocal() as db:
            db.query(AnalysisFeedback).delete()
            db.commit()
    wipe()
    yield
    wipe()


def rows():
    with SessionLocal() as db:
        return db.query(AnalysisFeedback).order_by(AnalysisFeedback.id).all()


def test_a_report_needs_no_account_and_stores_only_the_address():
    r = TestClient(app).post(URL, json={'url': 'https://u:p@garanti-x.top/giris?token=secret#me', 'verdict': 'dangerous', 'risk': 12})
    assert r.status_code == 202 and r.json() == {'status': 'received'}
    [row] = rows()
    assert (row.url, row.expected_verdict, row.risk, row.status, row.user_id) == \
        ('https://garanti-x.top/giris', 'dangerous', 12, 'pending', None)


@pytest.mark.parametrize('bad', ['localhost/admin', 'http://10.0.0.1/', 'ftp://a.com/x', 'javascript:alert(1)', 'merhaba nasilsin', 'http://[::1'])
def test_private_and_malformed_addresses_are_rejected(bad):
    assert TestClient(app).post(URL, json={'url': bad, 'verdict': 'safe'}).status_code == 422
    assert rows() == []


def test_one_client_is_one_voice_and_others_add_votes():
    for client in ('1.1.1.1', '1.1.1.1', '2.2.2.2'):
        feedback.submit('https://a.top/x', 'dangerous', 5, client)
    feedback.submit('https://a.top/x', 'safe', 5, '1.1.1.1')
    assert [(r.expected_verdict, r.votes) for r in rows()] == [('dangerous', 2), ('safe', 1)]


def test_limits_per_client_and_for_the_queue(monkeypatch):
    monkeypatch.setattr(feedback, 'PER_CLIENT_DAY', 2)
    feedback.submit('https://a.top/', 'safe', None, '1.1.1.1')
    feedback.submit('https://b.top/', 'safe', None, '1.1.1.1')
    with pytest.raises(feedback.TooMany):
        feedback.submit('https://c.top/', 'safe', None, '1.1.1.1')
    monkeypatch.setattr(feedback, 'MAX_PENDING', 2)
    with pytest.raises(feedback.TooMany):
        feedback.submit('https://d.top/', 'safe', None, '3.3.3.3')
    assert len(rows()) == 2


def test_only_approved_reports_reach_the_dataset():
    for url, verdict in (('https://kit.top/', 'dangerous'), ('https://shop.example.com/', 'safe'), ('https://waiting.top/', 'dangerous')):
        feedback.submit(url, verdict, None, '1.1.1.1')
    assert sources.user_reports('dangerous') == [] == sources.user_reports('safe')
    with SessionLocal() as db:
        for row in db.query(AnalysisFeedback).filter(AnalysisFeedback.url != 'https://waiting.top/'):
            row.status = 'resolved'
        db.commit()
    assert sources.user_reports('dangerous') == ['https://kit.top/']
    assert ('https://shop.example.com/', 'user_report') in sources.legit_candidates()
    assert 'user_report' in {s.name for s in sources.phishing_sources()}


def test_confirmed_false_alarms_are_collected_before_the_random_draw():
    cands = [(f'https://s{i}.example/', 'tranco') for i in range(50)] + [('https://shop.example.com/', 'user_report')]
    assert collect.pick_legit(cands, set(), 1) == [('https://shop.example.com/', 'user_report')]


def test_check_returns_the_judged_address(monkeypatch):
    from modules.engine import score
    monkeypatch.setattr(score, 'collect_url', lambda url, **kw: (score.parse(url), [], None, ['url']))
    r = TestClient(app).post('/api/v2/check', json={'text': 'Kargonuz bekliyor: http://ptt-x.top/a?b=1'}).json()
    assert r['url'] == 'http://ptt-x.top/a?b=1'
