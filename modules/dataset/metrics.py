"""Dataset health numbers: what was collected, from where, and how hard it is.

These back ``dataset-stats`` and the issue's acceptance checks:
  * new samples per day and the share that was alive when captured;
  * samples per source;
  * the share of legitimate pages that ask for a password or a card (hard negatives).
"""
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from bs4 import BeautifulSoup

from modules.engine.cloaking import asks_secrets as page_asks_secrets

from .store import Sample, Store

CARD_FIELD = re.compile(r'card|kart|cvv|cvc|expir|son.?kullanma', re.I)


def asks_for_secrets(html: str) -> bool:
    """True when the page has a password field or a payment-card field (login / checkout forms)."""
    if not html or ('<input' not in html.lower()):
        return False
    soup = BeautifulSoup(html[:500_000], 'html.parser')
    for field in soup.find_all('input'):
        kind = str(field.get('type') or '').lower()
        if kind == 'password':
            return True
        names = ' '.join(str(field.get(a) or '') for a in ('name', 'id', 'autocomplete', 'placeholder'))
        if kind not in ('hidden', 'submit', 'button', 'checkbox', 'radio') and CARD_FIELD.search(names):
            return True
    return False


def daily(store: Store, days: int = 30, *, today: datetime | None = None) -> list[dict]:
    """One row per day (oldest first) for the last ``days`` days: new samples, alive share, sources."""
    end = (today or datetime.now(UTC)).date()
    first = end - timedelta(days=days - 1)
    per_day: dict[str, dict] = {}
    for _url, label, source, captured_at, status, html_bytes in store.rows():
        day = captured_at[:10]
        if day < first.isoformat():
            continue
        d = per_day.setdefault(day, {'new': 0, 'alive': 0, 'phishing': 0, 'legit': 0, 'sources': Counter()})
        d['new'] += 1
        d['alive'] += int(bool(status and status < 400 and html_bytes > 200))
        d['phishing' if label == 1 else 'legit'] += 1
        d['sources'][source] += 1
    out = []
    for i in range(days):
        day = (first + timedelta(days=i)).isoformat()
        found = per_day.get(day)
        if found is None:
            out.append({'day': day, 'new': 0, 'alive': 0, 'alive_share': 0.0, 'phishing': 0, 'legit': 0, 'sources': {}})
            continue
        out.append({'day': day, 'new': found['new'], 'alive': found['alive'], 'alive_share': round(found['alive'] / found['new'], 4),
                    'phishing': found['phishing'], 'legit': found['legit'], 'sources': dict(found['sources'].most_common())})
    return out


def by_source(store: Store) -> dict[str, dict[str, int]]:
    """Per source: total samples and how many were alive."""
    out: dict[str, dict[str, int]] = defaultdict(lambda: {'samples': 0, 'alive': 0})
    for _, _, source, _, status, html_bytes in store.rows():
        out[source]['samples'] += 1
        out[source]['alive'] += int(bool(status and status < 400 and html_bytes > 200))
    return dict(sorted(out.items()))


def legit_form_share(store: Store) -> dict[str, float | int]:
    """How many reachable legitimate samples ask for a password or card (target: >= 30%)."""
    legit = [s for s in store.load() if s.label == 0]
    with_form = sum(asks_for_secrets(s.html) for s in legit)
    return {'legit_alive': len(legit), 'with_login_or_payment_form': with_form,
            'share': round(with_form / len(legit), 4) if legit else 0.0}


def _blank(html: str) -> bool:
    """A page that shows a visitor nothing to act on: no secret form and almost no text."""
    if page_asks_secrets(html):
        return False
    return len(BeautifulSoup(html[:500_000], 'html.parser').get_text(' ', strip=True)) < 300


def cloaking(samples: list[Sample]) -> dict[str, float | int]:
    """Issue #10: how many live phishing pages look blank to the crawler, before and after the mobile view.

    Only samples captured with both views count. "Blank" means the desktop view is dead or shows
    no secret form and almost no text; the mobile view "reveals" it when it asks for secrets.
    """
    rows = [s for s in samples if s.label == 1 and s.alive and s.mobile_status is not None]
    blank = [s for s in rows if not s.desktop_alive or _blank(s.html)]
    revealed = [s for s in blank if s.mobile_alive and page_asks_secrets(s.mobile_html)]
    n = len(rows)
    return {'phishing_with_both_views': n, 'blank_on_desktop': len(blank), 'revealed_by_mobile': len(revealed),
            'blank_share_desktop': round(len(blank) / n, 4) if n else 0.0,
            'blank_share_after_mobile': round((len(blank) - len(revealed)) / n, 4) if n else 0.0}


def summary(store: Store, days: int = 30) -> dict:
    rows = daily(store, days)
    last = rows[-1] if rows else {'new': 0, 'alive_share': 0.0}
    return {'samples': store.stats(), 'today': {'new': last['new'], 'alive_share': last['alive_share']},
            'daily': rows, 'by_source': by_source(store), 'legit_forms': legit_form_share(store),
            'cloaking': cloaking(list(store.load()))}
