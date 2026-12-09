"""Issue #12: drift alarm, weekly proposals, retention, README numbers and the admin stats API."""
import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.models import UserRole
from modules.dataset import evaluate, loop, tasks, train
from modules.dataset import router as dataset_router
from modules.dataset.store import Sample, Store, url_hash
from modules.engine import score as engine
from tests.test_authorization import make_user

PHISH = ('<html><head><title>Garanti BBVA Giriş</title></head><body><h1>Garanti BBVA</h1>'
         '<form action="next.php"><input name="tckn"><input type="password" name="sifre"></form>' + 'x' * 400 + '</body></html>')
LEGIT = '<html><head><title>Günlük haberler</title></head><body><h1>Gündem</h1>' + '<p>haber metni</p>' * 40 + '</body></html>'


def _result(at, det, fp, n=40):
    r = {'phishing': n, 'legit': n, 'detection_30': det, 'false_positive_30': fp, 'detection_60': det, 'false_positive_60': fp}
    return {'at': at.isoformat(timespec='seconds'), 'samples': 2 * n, 'held_out': r}


NOW = datetime(2026, 12, 9, 12, tzinfo=UTC)
STEADY = [_result(NOW - timedelta(days=d), 0.85 + 0.01 * (d % 2), 0.02) for d in range(1, 6)]


# ── drift ────────────────────────────────────────────────────────────

def test_no_alarm_for_a_normal_day():
    assert loop.drift(_result(NOW, 0.85, 0.02), STEADY) is None


def test_a_clear_drop_in_detection_raises_the_alarm():
    report = loop.drift(_result(NOW, 0.70, 0.02), STEADY)
    assert report and report['runs_compared'] == 5
    assert [a['metric'] for a in report['alerts']] == ['detection_30']
    assert 'yakalama' in report['alerts'][0]['message']


def test_a_clear_rise_in_false_alarms_raises_the_alarm():
    report = loop.drift(_result(NOW, 0.85, 0.06), STEADY)
    assert [a['metric'] for a in report['alerts']] == ['false_positive_30']


def test_too_little_history_or_data_never_alarms():
    assert loop.drift(_result(NOW, 0.10, 0.5), STEADY[:2]) is None
    assert loop.drift(_result(NOW, 0.10, 0.5, n=5), STEADY) is None
    # Runs older than a week do not count.
    old = [_result(NOW - timedelta(days=10 + d), 0.85, 0.02) for d in range(5)]
    assert loop.drift(_result(NOW, 0.10, 0.5), old) is None


def test_noisy_history_widens_the_margin():
    noisy = [_result(NOW - timedelta(days=d), det, 0.02) for d, det in enumerate([0.95, 0.75, 0.95, 0.75, 0.95], 1)]
    assert loop.drift(_result(NOW, 0.78, 0.02), noisy) is None


def test_a_deliberately_broken_rule_triggers_the_alarm(tmp_path, monkeypatch):
    """Acceptance check: break the page rules, re-evaluate, and the alarm (with e-mail) fires."""
    store = Store(tmp_path)
    for i in range(120):
        # The address alone looks harmless and no two pages share a kit: only the page rules catch these.
        page = PHISH.replace('name="tckn"', f'name="kimlik_{i}"')
        store.add(Sample(f'https://p{i}q.example/x', 1, 'openphish', '2026-12-08T10:00:00+00:00', 200, f'https://p{i}q.example/x', page))
        store.add(Sample(f'https://www.gazete.example/haber/{i}', 0, 'tranco', '2026-12-08T10:00:00+00:00', 200,
                         f'https://www.gazete.example/haber/{i}', LEGIT))
    healthy = evaluate.run(store, record=False)
    assert healthy['held_out']['detection_30'] >= 0.9
    for d in range(1, 5):
        past = {**healthy, 'at': (datetime.now(UTC) - timedelta(days=d)).isoformat(timespec='seconds')}
        store.record_run(past['at'], json.dumps(past))

    monkeypatch.setattr(engine, 'page_signals', lambda t, page: [])  # the bug
    sent = []
    monkeypatch.setenv('DATASET_ALERT_EMAIL', 'ops@example.com')
    monkeypatch.setenv('SMTP_HOST', 'smtp.example.com')
    monkeypatch.setenv('SMTP_FROM', 'panoptes@example.com')
    monkeypatch.setattr('app.mailer.send_mail', lambda to, subject, body: sent.append((to, subject, body)))

    broken = evaluate.run(store, record=True)
    assert broken['drift'] and broken['drift']['alerts'][0]['metric'] == 'detection_30'
    assert loop.check_drift(broken)
    assert sent and sent[0][0] == 'ops@example.com' and 'bozulma' in sent[0][1]
    # The alarm is part of the recorded history too.
    assert store.history(1)[0]['drift']['alerts']


def test_notify_only_mails_when_configured(monkeypatch):
    monkeypatch.setattr('app.mailer.send_mail', lambda *a: (_ for _ in ()).throw(AssertionError('no mail')))
    monkeypatch.delenv('DATASET_ALERT_EMAIL', raising=False)
    assert loop.notify('konu', 'gövde') is False


# ── weekly proposal ──────────────────────────────────────────────────

def _proposal(improves: bool):
    before = {'held_out': {'detection_30': 0.80, 'false_positive_30': 0.03, 'detection_60': 0.5, 'false_positive_60': 0.01, 'phishing': 50, 'legit': 50}}
    after = {'held_out': {**before['held_out'], 'detection_30': 0.86 if improves else 0.79}}
    return train.Proposal({'password_form': 9.0}, {'password_form': 6.0}, {'password_form': (10, 30)}, before, after, 200)


def test_weekly_proposal_is_written_for_review_not_applied(tmp_path, monkeypatch):
    monkeypatch.setattr(train, 'propose', lambda store: _proposal(True))
    monkeypatch.setattr(loop, 'notify', lambda *a: True)
    path = loop.weekly_proposal(Store(tmp_path / 'ds'), tmp_path / 'proposals')
    assert path and path.exists() and path.with_suffix('.txt').exists()
    assert json.loads(path.read_text())['weights'] == {'password_form': 9.0}
    assert not engine.WEIGHTS_FILE.exists(), 'nothing is applied automatically'

    weights = loop.apply_proposal(path)
    assert weights == {'password_form': 9.0}
    assert json.loads(engine.WEIGHTS_FILE.read_text())['weights'] == {'password_form': 9.0}


def test_no_proposal_when_new_weights_are_not_better(tmp_path, monkeypatch):
    monkeypatch.setattr(train, 'propose', lambda store: _proposal(False))
    assert loop.weekly_proposal(Store(tmp_path / 'ds'), tmp_path / 'proposals') is None
    assert not (tmp_path / 'proposals').exists()


# ── retention ────────────────────────────────────────────────────────

def test_prune_removes_the_oldest_samples_until_under_the_cap(tmp_path):
    store = Store(tmp_path)
    for day in range(1, 6):
        url = f'https://s{day}.example/'
        store.add(Sample(url, 0, 'tranco', f'2026-12-0{day}T00:00:00+00:00', 200, url, 'y' * 50_000))
        store.shot_path(url_hash(url)).write_bytes(b'p' * 10_000)
    used = loop.disk_usage(store)
    result = loop.prune(store, used // 2)
    assert result['removed'] >= 2 and result['bytes_after'] <= used // 2
    left = sorted(r[0] for r in store.rows())
    assert 'https://s1.example/' not in left and 'https://s5.example/' in left
    assert not store.shot_path(url_hash('https://s1.example/')).exists()
    assert loop.prune(store, 10 ** 9)['removed'] == 0


# ── README and per-day metrics ───────────────────────────────────────

def test_readme_accuracy_block_is_rewritten_between_markers(tmp_path):
    readme = tmp_path / 'README.md'
    readme.write_text(f'# X\n\n## Accuracy\n\n{loop.README_START}\nold numbers\n{loop.README_END}\n\n## API\n')
    assert loop.update_readme(readme, _result(NOW, 0.912, 0.004))
    text = readme.read_text()
    assert 'old numbers' not in text and '**91%**' in text and '0.4%' in text and text.endswith('## API\n')
    readme.write_text('# no markers\n')
    assert not loop.update_readme(readme, _result(NOW, 0.9, 0.0))


def test_report_has_per_day_rates():
    rows = [evaluate.Scored(Sample('https://a.example/', 1, 'openphish', '2026-12-08T01:00:00+00:00'), [], 70),
            evaluate.Scored(Sample('https://b.example/', 1, 'openphish', '2026-12-09T01:00:00+00:00'), [], 10)]
    by_day = evaluate.report(rows)['by_day']
    assert by_day['2026-12-08']['detection_30'] == 1.0 and by_day['2026-12-09']['detection_30'] == 0.0


def test_repo_readme_has_the_accuracy_markers():
    from pathlib import Path
    text = (Path(__file__).resolve().parents[1] / 'README.md').read_text(encoding='utf-8')
    assert loop.README_START in text and loop.README_END in text


# ── jobs and API ─────────────────────────────────────────────────────

def test_collect_job_measures_alarms_and_prunes(monkeypatch):
    calls = []
    monkeypatch.setattr(tasks.collect, 'run', lambda *a, **k: {'captured': 1})
    monkeypatch.setattr(tasks.evaluate, 'run', lambda record: {'at': 'x', 'drift': None})
    monkeypatch.setattr(tasks.loop, 'check_drift', lambda result: calls.append('drift'))
    monkeypatch.setattr(tasks.loop, 'prune', lambda store, cap: calls.append(('prune', cap)))
    monkeypatch.setattr(tasks, 'Store', lambda: None)
    assert tasks.collect_daily() == {'captured': 1}
    assert calls == ['drift', ('prune', 5000 * 1024 * 1024)]


def test_weekly_job_returns_the_proposal_path(monkeypatch, tmp_path):
    monkeypatch.setattr(tasks.loop, 'weekly_proposal', lambda: tmp_path / 'p.json')
    monkeypatch.setattr(tasks.loop, 'refresh_readme', lambda: (_ for _ in ()).throw(AssertionError('readme is opt-in')))
    assert tasks.propose_weekly() == str(tmp_path / 'p.json')


def test_weekly_job_refreshes_the_readme_when_enabled(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setenv('DATASET_UPDATE_README', 'true')
    monkeypatch.setattr(tasks.loop, 'weekly_proposal', lambda: None)
    monkeypatch.setattr(tasks.loop, 'refresh_readme', lambda: calls.append('readme'))
    assert tasks.propose_weekly() is None
    assert calls == ['readme']


def test_refresh_readme_uses_the_latest_run_only_when_big_enough(tmp_path):
    readme = tmp_path / 'README.md'
    readme.write_text(f'{loop.README_START}\nESKI-TABLO\n{loop.README_END}\n')
    store = Store(tmp_path / 'ds')
    assert not loop.refresh_readme(store, readme), 'no run yet'
    store.record_run('2026-12-01T00:00:00+00:00', json.dumps(_result(NOW, 0.9, 0.01, n=5)))
    assert not loop.refresh_readme(store, readme), 'five per class is noise'
    assert 'ESKI-TABLO' in readme.read_text()
    store.record_run('2026-12-08T00:00:00+00:00', json.dumps(_result(NOW, 0.873, 0.012)))
    assert loop.refresh_readme(store, readme)
    assert '**87%**' in readme.read_text() and 'ESKI-TABLO' not in readme.read_text()


@pytest.mark.parametrize('role, status', [(UserRole.free, 403), (UserRole.admin, 200)])
def test_dataset_stats_api_is_admin_only(role, status, tmp_path, monkeypatch):
    store = Store(tmp_path)
    store.add(Sample('https://a.example/', 0, 'login', '2026-12-09T00:00:00+00:00', 200, 'https://a.example/', LEGIT))
    store.record_run('2026-12-09T00:00:00+00:00', json.dumps(_result(NOW, 0.9, 0.01)))
    monkeypatch.setattr(dataset_router, 'Store', lambda: store)
    _, key = make_user(role)
    response = TestClient(app).get('/api/v2/dataset/stats?days=7', headers={'X-API-Key': key})
    assert response.status_code == status
    if status == 200:
        body = response.json()
        assert len(body['daily']) == 7 and body['by_source']['login']['samples'] == 1
        assert body['evaluations'][0]['held_out']['detection_30'] == 0.9
