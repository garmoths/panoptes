"""One endpoint for everything the UI checks: paste a link, SMS or e-mail."""
from dataclasses import asdict
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from . import analyze, extract, feedback, feeds

router = APIRouter(tags=['check'])


class CheckRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=20000, description='A URL, an SMS or a raw e-mail.')


class SignalOut(BaseModel):
    code: str
    weight: float
    reason: str
    group: str = Field(description='url, brand, content or age')


AuthResult = Literal['pass', 'fail', 'none', 'unknown']


class SenderOut(BaseModel):
    name: str
    address: str
    reply_to: str
    spf: AuthResult = Field(description="As the receiving server wrote it; 'none': the domain publishes no record; 'unknown': header missing")
    dkim: AuthResult
    dmarc: AuthResult


class CheckResponse(BaseModel):
    kind: str = Field(description='url, sms or email')
    risk: int = Field(ge=0, le=100, description="Panoptes' own score; 0 harmless, 100 certainly malicious")
    level: str = Field(description='safe, suspicious or danger')
    signals: list[SignalOut] = Field(description='Evidence behind the score, strongest first')
    listed_in: list[str] = Field(description='Public phishing feeds that also list this URL (confirmation)')
    target: str = Field(description='Host that was judged, after redirects')
    url: str = Field(default='', description='The judged address as written in the input; for a message, its riskiest link')
    sender: SenderOut | None = Field(default=None, description='Only for an e-mail with a From header')
    reachable: bool | None = Field(default=None, description='False: the page was not seen, so a low score is not a clean bill')
    blocked: bool = Field(default=False, description='A bot wall or access block stood in front of the page; it is never bypassed')
    title: str = ''
    checked: list[str] = Field(description='Engine groups that ran (a group missing here was not evaluated)')


@router.post('', response_model=CheckResponse, summary='Check a link, SMS or e-mail')
def check(body: CheckRequest) -> dict:
    """Runs the local engine (no API keys) and looks the URL up in the mirrored public feeds."""
    return analyze(body.text).to_dict()


class ExtractResponse(BaseModel):
    text: str = Field(description='What was read. OCR can misread letters, so show the judged address with the verdict.')
    source: str = Field(description='qr, image or email')
    truncated: bool = Field(description='True when the text was cut to the 20000 characters /check accepts')


@router.post('/extract', response_model=ExtractResponse, summary='Read a QR code, a screenshot or a saved e-mail',
             openapi_extra={'requestBody': {'required': True, 'content': {
                 'application/octet-stream': {'schema': {'type': 'string', 'format': 'binary'}}}}})
async def extract_text(request: Request) -> dict:
    """Send the file itself as the body (PNG, JPEG, WebP or .eml, up to 8 MB). It is read in memory and never stored.

    A raw body on purpose: multipart parsing spools large uploads to a temporary file on disk.
    """
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > extract.MAX_BYTES:
            raise HTTPException(413, 'Dosya çok büyük. En fazla 8 MB olabilir.')
    try:
        return asdict(await run_in_threadpool(extract.from_file, bytes(data)))
    except extract.Unreadable as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get('/feeds', summary='Mirrored public phishing feeds and their sizes')
def feed_sizes() -> dict:
    return {'feeds': feeds.sizes()}


class FeedbackIn(BaseModel):
    url: str = Field(min_length=4, max_length=2048, description='The address that was judged. Query string and fragment are dropped.')
    verdict: Literal['safe', 'dangerous'] = Field(description='What the user says it really is')
    risk: int | None = Field(default=None, ge=0, le=100, description='The score being disputed')


class FeedbackOut(BaseModel):
    status: str = Field(description="'received', also when the same report was already sent")


@router.post('/feedback', response_model=FeedbackOut, status_code=202, summary='Report a wrong verdict (no account)')
def report_verdict(body: FeedbackIn, request: Request) -> dict:
    """Stores the address only, never the message it came in. Nothing changes until an admin approves it."""
    client = request.client.host if request.client else 'unknown'
    try:
        feedback.submit(body.url, body.verdict, body.risk, client)
    except feedback.NotReportable as exc:
        raise HTTPException(422, str(exc)) from exc
    except feedback.TooMany as exc:
        raise HTTPException(429, str(exc)) from exc
    return {'status': 'received'}


class RecentOut(BaseModel):
    host: str = Field(description='Host with every label but the TLD masked, so it cannot be visited by mistake')
    target: str = Field(description="Brand the page imitates, or '' when unknown")
    seen: datetime | None = Field(description='When Panoptes stored it (import or crawl time, not the original report time)')
    source: str = Field(description="'Panoptes Keşif' (crawler, confirmed by an operator) or 'PhishTank'")


_UNKNOWN_TARGETS = {'', 'other', 'unknown'}


def mask_host(host: str) -> str:
    """Keep the shape of a phishing host, never the host itself: 'paypa1-login.top' -> 'p••••••n.top'."""
    labels = host.lower().removeprefix('www.').split('.')
    if len(labels) < 2:
        return '•' * min(len(host), 8)

    def mask(label: str) -> str:
        if len(label) <= 2:
            return label[:1] + '•'
        return label[0] + '•' * min(len(label) - 2, 6) + label[-1]

    return '.'.join([*(mask(label) for label in labels[:-1]), labels[-1]])


@router.get('/recent', response_model=list[RecentOut], summary='Latest known phishing hosts, masked')
def recent(limit: int = Query(8, ge=1, le=20)) -> list[dict]:
    """Newest entries from the crawler and the mirrored PhishTank import, one per host.

    Entries with a known target brand come first. Public and read-only: full
    URLs and hosts never leave the server.
    """
    from app.database import SessionLocal
    from app.models import PhishingURL

    with SessionLocal() as db:
        rows = (db.query(PhishingURL.domain_norm, PhishingURL.target, PhishingURL.submission_time, PhishingURL.phish_id)
                .filter(PhishingURL.domain_norm.isnot(None), PhishingURL.domain_norm != '')
                .order_by(PhishingURL.submission_time.desc())
                .limit(limit * 40).all())
    entries: list[dict] = []
    seen_hosts: set[str] = set()
    for host, target, when, phish_id in rows:
        if host in seen_hosts:
            continue
        seen_hosts.add(host)
        entries.append({
            'host': mask_host(host),
            'target': '' if (target or '').strip().lower() in _UNKNOWN_TARGETS else target.strip(),
            'seen': when,
            'source': feeds.CRAWLER_TITLE if (phish_id or '').startswith('CRAWL-') else 'PhishTank',
        })
    # Stable sort: known brands first, newest first within each group.
    entries.sort(key=lambda e: e['target'] == '')
    return entries[:limit]
