"""Reports of wrong verdicts from the public page.

Privacy: only the address is stored, without its query string, fragment or credentials (they can
carry tokens and names). The reporter's IP is used, hashed, for limits that expire within a day,
and is never written next to the report.

Trust: a report is a claim. It waits as ``pending`` until an admin resolves it, and only resolved
reports reach the dataset (``modules/dataset/sources.py``), never the engine directly.
"""
import hashlib
import ipaddress
from urllib.parse import urlsplit

from app import runtime_store as store

from .signals import parse

PER_CLIENT_DAY = 30
#: Ceiling on unreviewed public reports, so nobody can fill the disk.
MAX_PENDING = 5000


class NotReportable(ValueError):
    """The text is not a public web address."""


class TooMany(RuntimeError):
    """This client, or the review queue, is over its limit."""


def clean_url(raw: str) -> str:
    raw = raw.strip()
    if '://' in raw and not raw.lower().startswith(('http://', 'https://')):
        raise NotReportable('Yalnızca web adresleri bildirilebilir.')
    try:
        t = parse(raw)
        scheme = t.url.split('://', 1)[0].lower()
        port = urlsplit(t.url).port
        path = t.url.split('://', 1)[1].split('#')[0].split('?')[0].partition('/')[2]
    except ValueError as exc:
        raise NotReportable('Adres okunamadı.') from exc
    try:
        public = ipaddress.ip_address(t.host).is_global
    except ValueError:
        public = bool(t.suffix) and '.' in t.host
    if not public or any(c.isspace() for c in raw):
        raise NotReportable('Yalnızca herkese açık web adresleri bildirilebilir.')
    return f'{scheme}://{t.host}{f":{port}" if port else ""}/{path}'[:2000]


def submit(url: str, verdict: str, risk: int | None, client: str) -> None:
    from app.database import SessionLocal
    from app.models import AnalysisFeedback

    url = clean_url(url)
    who = hashlib.sha256(client.encode()).hexdigest()
    same = hashlib.sha256(f'{who}|{url}|{verdict}'.encode()).hexdigest()
    if store.get('feedback:same:' + same):
        return   # one voice per address and day
    if not store.increment('feedback:day:' + who, ttl=86400, limit=PER_CLIENT_DAY)[1]:
        raise TooMany('Bugünlük bildirim sınırına ulaştın. Yarın yeniden deneyebilirsin.')
    with SessionLocal() as db:
        pending = db.query(AnalysisFeedback).filter(AnalysisFeedback.user_id.is_(None), AnalysisFeedback.status == 'pending')
        row = pending.filter(AnalysisFeedback.url == url, AnalysisFeedback.expected_verdict == verdict).first()
        if row is not None:
            row.votes = AnalysisFeedback.votes + 1
        elif pending.count() >= MAX_PENDING:
            raise TooMany('Şu an çok fazla bildirim bekliyor. Daha sonra yeniden dene.')
        else:
            db.add(AnalysisFeedback(url=url, expected_verdict=verdict, reason='', risk=risk, votes=1))
        db.commit()
    store.put('feedback:same:' + same, True, ttl=86400)
