"""How the engines' findings support each other inside one check.

Adding every weight up is wrong in one case: when several engines describe the *same* fact. A page on
vercel.app is on shared hosting, on a "risky" network, behind a "risky" DNS provider and under a bulk
certificate, four signals for one circumstance, and an honest portfolio there read as suspicious.

* The hosting family counts once: its strongest signal in full, the others at a quarter.
* Hosting is circumstantial. It keeps its weight when another engine found something (a brand, a form,
  a lure, a random name...); alone it stays below "suspicious".
* On shared hosting the domain's age is the platform's age, so it says nothing in the page's favour.

The result is ordinary signals with adjusted weights, so the score remains their sum and every reason
shown to the user is still worth exactly what it says. There is no loop: one pass, order-independent.
What engines learn from each other *between* checks is in ``learning.py``.
"""
from dataclasses import replace

from .signals import Signal

HOSTING = frozenset({'shared_host', 'risky_hosting', 'risky_dns', 'bulk_certificate', 'free_dns'})
#: True of too many harmless pages to back anything up.
NO_SUPPORT = HOSTING | {'no_tls', 'ml_model'}
REPEAT = 0.25          # share kept by the second, third... signal of the family
ALONE = 10.0           # total for hosting and missing TLS without support: risk 25, below "suspicious"


def combine(signals: list[Signal]) -> list[Signal]:
    hosting = sorted((s for s in signals if s.code in HOSTING and s.weight > 0), key=lambda s: (-s.weight, s.code))
    if not hosting:
        return signals
    weights = {s.code: s.weight * (1 if i == 0 else REPEAT) for i, s in enumerate(hosting)}
    if not any(s.weight > 0 and s.code not in NO_SUPPORT for s in signals):
        weights |= {s.code: s.weight for s in signals if s.code == 'no_tls'}
        total = sum(weights.values())
        if total > ALONE:
            weights = {code: w * ALONE / total for code, w in weights.items()}
    if 'shared_host' in weights:
        signals = [s for s in signals if s.code != 'old_domain']
    out = [replace(s, weight=round(weights[s.code], 2)) if s.code in weights else s for s in signals]
    return sorted(out, key=lambda s: (-s.weight, s.code))
