"""The continuous learning loop (issue #12): collect -> measure -> propose, and notice decay.

* **Drift alarm**: every evaluation is compared with the previous 7 days. When detection
  drops or false alarms rise beyond ``max(fixed margin, 2 standard deviations)`` the run
  carries a ``drift`` entry; the daily task logs it and e-mails ``DATASET_ALERT_EMAIL``.
  Too little history or too few held-out samples never raise an alarm (noise, not news).
* **Weekly proposal**: new weights are fitted every week; when they beat the current ones
  on held-out data they are written to ``data/dataset/proposals/`` as JSON plus a readable
  summary. Nothing is applied automatically: ``dataset-apply-proposal <file>`` does that.
* **Retention**: HTML and screenshots stay under ``DATASET_MAX_MB``; the oldest samples go
  first (row and files), so the same URL may be captured again if a feed lists it later.
* **README numbers**: ``dataset-readme`` rewrites the Accuracy table from the last run.
"""
import json
import logging
import statistics
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.config import ROOT_DIR, get_settings

from .store import DATASET_DIR, Store, url_hash

logger = logging.getLogger(__name__)

PROPOSALS_DIR = DATASET_DIR / 'proposals'
WINDOW = timedelta(days=7)
MIN_HISTORY = 3            # earlier runs needed in the window before an alarm can fire
MIN_HELD_OUT = 20          # phishing and legit samples each, in the held-out half
DETECTION_DROP = 0.05      # absolute floor for a meaningful drop in detection at risk >= 30
FALSE_POSITIVE_RISE = 0.02  # absolute floor for a meaningful rise in false alarms
README_START = '<!-- accuracy:start -->'
README_END = '<!-- accuracy:end -->'


def _at(entry: dict) -> datetime:
    return datetime.fromisoformat(str(entry['at']))


def drift(current: dict, history: list[dict]) -> dict | None:
    """A drift report when ``current`` is clearly worse than the last 7 days, else None."""
    now = _at(current)
    window = [h for h in history if h.get('at') != current.get('at') and timedelta(0) < now - _at(h) <= WINDOW
              and 'held_out' in h]
    cur = current.get('held_out', {})
    if len(window) < MIN_HISTORY or min(cur.get('phishing', 0), cur.get('legit', 0)) < MIN_HELD_OUT:
        return None
    alerts = []
    for metric, worse, floor, label in (('detection_30', -1, DETECTION_DROP, 'yakalama'),
                                        ('false_positive_30', 1, FALSE_POSITIVE_RISE, 'yanlış alarm')):
        past = [float(h['held_out'][metric]) for h in window]
        mean = statistics.fmean(past)
        spread = statistics.pstdev(past) if len(past) > 1 else 0.0
        margin = max(floor, 2 * spread)
        value = float(cur[metric])
        if (value - mean) * worse > margin:
            alerts.append({'metric': metric, 'value': value, 'mean_7d': round(mean, 4), 'margin': round(margin, 4),
                           'message': f'{label} oranı %{100 * value:.1f}; son 7 günün ortalaması %{100 * mean:.1f}.'})
    return {'runs_compared': len(window), 'alerts': alerts} if alerts else None


def notify(subject: str, body: str) -> bool:
    """Log the message and e-mail it to DATASET_ALERT_EMAIL when SMTP is configured. True if mailed."""
    logger.warning('%s\n%s', subject, body)
    settings = get_settings()
    if not settings.dataset_alert_email or not settings.recovery_mail_enabled:
        return False
    from app.mailer import send_mail
    try:
        send_mail(settings.dataset_alert_email, subject, body)
        return True
    except Exception:
        logger.warning('Could not e-mail the dataset alert', exc_info=True)
        return False


def check_drift(result: dict) -> bool:
    """Raise the alarm for an evaluation result that carries a drift report. True if it did."""
    report = result.get('drift')
    if not report:
        return False
    lines = [a['message'] for a in report['alerts']]
    notify('Panoptes: ölçümde bozulma', '\n'.join(lines) + f"\n\nÖlçüm zamanı: {result['at']}\nKarşılaştırılan ölçüm: {report['runs_compared']}")
    return True


def weekly_proposal(store: Store | None = None, out_dir: Path | None = None) -> Path | None:
    """Fit new weights; write them as a proposal only if they beat the current ones on held-out data."""
    from . import train
    proposal = train.propose(store or Store())
    if not (proposal.improves and proposal.weights):
        logger.info('Weekly training: no better weights (%d samples)', proposal.samples)
        return None
    out_dir = out_dir or PROPOSALS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime('%Y-%m-%dT%H%M')
    path = out_dir / f'weights-{stamp}.json'
    path.write_text(json.dumps({'proposed_at': stamp, 'samples': proposal.samples, 'weights': proposal.weights,
                                'held_out_before': proposal.before['held_out'], 'held_out_after': proposal.after['held_out']},
                               indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    path.with_suffix('.txt').write_text(train.describe(proposal) + '\n', encoding='utf-8')
    notify('Panoptes: yeni puan önerisi', train.describe(proposal) + f'\n\nUygulamak için: python -m app.cli dataset-apply-proposal {path}')
    return path


def apply_proposal(path: Path) -> dict:
    """Write a reviewed proposal's weights where the engine reads them."""
    from modules.engine import score as engine
    data = json.loads(path.read_text(encoding='utf-8'))
    weights = {str(k): float(v) for k, v in data['weights'].items()}
    engine.WEIGHTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    engine.WEIGHTS_FILE.write_text(json.dumps({
        'trained_at': data.get('proposed_at', ''), 'applied_at': datetime.now(UTC).isoformat(timespec='seconds'),
        'samples': data.get('samples'), 'held_out_before': data.get('held_out_before'),
        'held_out_after': data.get('held_out_after'), 'weights': dict(sorted(weights.items())),
    }, indent=2, ensure_ascii=False) + '\n')
    return weights


def disk_usage(store: Store) -> int:
    return sum(p.stat().st_size for d in (store.html_dir, store.shot_dir) for p in d.iterdir() if p.is_file())


def prune(store: Store, max_bytes: int) -> dict:
    """Delete the oldest samples (index row, HTML and screenshot) until the files fit ``max_bytes``."""
    before = used = disk_usage(store)
    removed = 0
    if used > max_bytes:
        for url, *_ in sorted(store.rows(), key=lambda r: r[3]):
            if used <= max_bytes:
                break
            key = url_hash(url)
            for path in (store.html_dir / f'{key}.html.gz', store.mobile_path(key), store.shot_path(key)):
                if path.exists():
                    used -= path.stat().st_size
                    path.unlink()
            store.remove(url)
            removed += 1
    return {'removed': removed, 'bytes_before': before, 'bytes_after': used, 'max_bytes': max_bytes}


def readme_block(result: dict) -> str:
    h = result['held_out']
    day = str(result['at'])[:10]
    return '\n'.join([
        README_START,
        f"Measured with `python -m app.cli dataset-eval` on {result['samples']} reachable pages of the dataset on {day}. "
        '**Feeds were switched off**, so this is the engine alone; numbers are on the held-out half, which training never sees.',
        '',
        '| Threshold | Detection | False positives |',
        '|---|---|---|',
        f"| \"suspicious\" or worse (risk ≥ 30) | **{100 * h['detection_30']:.0f}%** | {100 * h['false_positive_30']:.1f}% |",
        f"| \"dangerous\" (risk ≥ 60) | {100 * h['detection_60']:.0f}% | {100 * h['false_positive_60']:.1f}% |",
        '',
        f"Held-out half: {h['phishing']} phishing / {h['legit']} legitimate pages.",
        README_END,
    ])


def update_readme(path: Path, result: dict) -> bool:
    """Replace the marked Accuracy block in ``path``. False when the markers are missing."""
    text = path.read_text(encoding='utf-8')
    start, end = text.find(README_START), text.find(README_END)
    if start < 0 or end < start:
        return False
    path.write_text(text[:start] + readme_block(result) + text[end + len(README_END):], encoding='utf-8')
    return True


def refresh_readme(store: Store | None = None, path: Path | None = None) -> bool:
    """Weekly: rewrite README's Accuracy table from the latest run, only once both held-out halves are big enough."""
    last = (store or Store()).history(1)
    if not last:
        return False
    held = last[0].get('held_out') or {}
    if min(held.get('phishing', 0), held.get('legit', 0)) < MIN_HELD_OUT:
        logger.info('README not refreshed: held-out half too small (%s)', held)
        return False
    return update_readme(path or ROOT_DIR / 'README.md', last[0])
