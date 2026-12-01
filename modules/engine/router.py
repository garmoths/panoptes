"""One endpoint for everything the UI checks: paste a link, SMS or e-mail."""
from fastapi import APIRouter
from pydantic import BaseModel, Field

from . import analyze, feeds

router = APIRouter(tags=['check'])


class CheckRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=20000, description='A URL, an SMS or a raw e-mail.')


class SignalOut(BaseModel):
    code: str
    weight: float
    reason: str
    group: str = Field(description='url, brand, content or age')


class CheckResponse(BaseModel):
    kind: str = Field(description='url, sms or email')
    risk: int = Field(ge=0, le=100, description="Panoptes' own score; 0 harmless, 100 certainly malicious")
    level: str = Field(description='safe, suspicious or danger')
    signals: list[SignalOut] = Field(description='Evidence behind the score, strongest first')
    listed_in: list[str] = Field(description='Public phishing feeds that also list this URL (confirmation)')
    target: str = Field(description='Host that was judged, after redirects')
    reachable: bool | None = None
    title: str = ''
    checked: list[str] = Field(description='Engine groups that ran (a group missing here was not evaluated)')


@router.post('', response_model=CheckResponse, summary='Check a link, SMS or e-mail')
def check(body: CheckRequest) -> dict:
    """Runs the local engine (no API keys) and looks the URL up in the mirrored public feeds."""
    return analyze(body.text).to_dict()


@router.get('/feeds', summary='Mirrored public phishing feeds and their sizes')
def feed_sizes() -> dict:
    return {'feeds': feeds.sizes()}
