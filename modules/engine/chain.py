"""How the engines' findings support each other inside one check.

Adding every weight up is wrong in one case: when several engines describe the *same* fact. A page on
vercel.app is on shared hosting, on a "risky" network and behind a "risky" DNS provider, three signals
for one circumstance, and an honest portfolio there read as suspicious.

* The hosting family counts once: its strongest signal in full, the others at a quarter.
* Hosting is circumstantial. It keeps its weight when another engine found something (a brand, a form,
  a lure, a random name...); alone it stays below "suspicious".
* Having a login form is circumstantial too: "it asks for a password", "it is mostly a form" and "the address says
  login" are one fact, and alone they stay below "suspicious".
* On shared hosting the domain's age is the platform's age, so it says nothing in the page's favour.

The result is ordinary signals with adjusted weights, so the score remains their sum and every reason
shown to the user is still worth exactly what it says. There is no loop: one pass, order-independent.
What engines learn from each other *between* checks is in ``learning.py``.
"""
from dataclasses import replace

from .signals import Signal

HOSTING = frozenset({'shared_host', 'risky_hosting', 'risky_dns', 'free_dns'})
#: A page with a login form on it, said in three ways. Every small shop and school has one.
LOGIN_PAGE = frozenset({'password_form', 'bare_login', 'lure_words'})
#: True of too many harmless pages to back anything up.
NO_SUPPORT = HOSTING | {'no_tls', 'hyphenated', 'ml_model', 'url_model'}
REPEAT = 0.25          # share kept by the second, third... signal of the family
ALONE = 10.0           # total for circumstances without support: risk 25, below "suspicious"


def _raising(signals: list[Signal]) -> set[str]:
    return {s.code for s in signals if s.weight > 0}


def circumstantial(signals: list[Signal]) -> bool:
    """Nothing here but where a page is hosted, or that it has a login form: true of countless honest sites."""
    codes = _raising(signals)
    return not codes - NO_SUPPORT or not codes - LOGIN_PAGE - {'no_tls', 'ml_model'}


def _cap(signals: list[Signal], codes: frozenset[str], weights: dict[str, float]) -> dict[str, float]:
    weights = weights | {s.code: s.weight for s in signals if s.code in codes and s.weight > 0 and s.code not in weights}
    total = sum(weights.values())
    return {code: w * ALONE / total for code, w in weights.items()} if total > ALONE else weights


def combine(signals: list[Signal]) -> list[Signal]:
    hosting = sorted((s for s in signals if s.code in HOSTING and s.weight > 0), key=lambda s: (-s.weight, s.code))
    weights = {s.code: s.weight * (1 if i == 0 else REPEAT) for i, s in enumerate(hosting)}
    if circumstantial(signals):
        weights = _cap(signals, LOGIN_PAGE | {'no_tls'}, weights)
    if not weights:
        return signals
    if 'shared_host' in weights or any(s.code == 'free_name' for s in signals):
        signals = [s for s in signals if s.code != 'old_domain']
    out = [replace(s, weight=round(weights[s.code], 2)) if s.code in weights else s for s in signals]
    return sorted(out, key=lambda s: (-s.weight, s.code))
