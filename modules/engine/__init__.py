"""Panoptes detection engine: local, keyless, explainable.

    from modules.engine import analyze
    analyze('https://garanti-guvenlik.top/giris')  # -> Result(risk=..., signals=[...], listed_in=[...])
"""
from .score import Result, analyze_text, analyze_url
from .signals import extract_urls


def detect_kind(text: str) -> str:
    t = text.strip()
    if not any(c.isspace() for c in t) and extract_urls(t):
        return 'url'
    if t.lower().startswith(('from:', 'kimden:', 'subject:', 'konu:')) or len(t) > 400 or t.count('\n') > 6:
        return 'email'
    return 'sms'


def analyze(text: str, **kw) -> Result:
    kind = detect_kind(text)
    return analyze_url(text.strip(), **kw) if kind == 'url' else analyze_text(text, kind, **kw)


__all__ = ['Result', 'analyze', 'analyze_text', 'analyze_url', 'detect_kind']
