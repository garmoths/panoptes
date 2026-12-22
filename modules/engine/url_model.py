"""What phishing addresses look like, learned from the public lists instead of written as rules.

Every list update brings thousands of new phishing addresses. ``modules/dataset/self_learning.py`` fits
a linear model on pieces of them (character runs of the host, words of the path, shape) against addresses
of honest sites, so a new naming habit is picked up by the next training and nobody has to add a rule.

* It reads the address only: nothing is fetched and nothing leaves the machine.
* It can raise a risk, never lower it: an address that looks ordinary proves nothing.
* Its strength comes from cross-validation: only a score that fewer than 1 in 1000 unseen honest addresses
  reach is enough for "suspicious" on its own. Weaker scores back up other findings.
* On shared hosting the platform's name is left out, or every page on github.io would look alike.

Without ``data/engine/url_model.npz`` the engine works as before.
"""
import hashlib
import json
import logging
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

from app.config import DATA_DIR

from .brands import SHARED_HOSTS
from .signals import Signal, Target
from .url_signals import RESTRICTED, SHORTENERS, brand_owned

logger = logging.getLogger(__name__)

MODEL_FILE = DATA_DIR / 'engine' / 'url_model.npz'
VERSION = 1
SIZE = 2 ** 17
#: (share of unseen honest addresses that may reach the score, weight). 20 alone is risk 44, 11 alone is 28.
TIERS = ((0.001, 20.0), (0.005, 11.0), (0.02, 5.0))


def on_shared_host(t: Target) -> bool:
    return t.registrable in SHARED_HOSTS


def pieces(t: Target) -> list[int]:
    """The address as hashed pieces."""
    shared = on_shared_host(t)
    host = (t.subdomain if shared else t.host).removeprefix('www.')
    path = t.path[:120]
    framed = f'^{host}$'
    out = {'h' + framed[i:i + n] for n in (3, 4, 5) for i in range(len(framed) - n + 1)}
    out |= {'p' + word for word in re.findall(r'[a-z]{3,}', path)}
    if not shared:
        out.add('s' + t.suffix)
        out.add(f'depth{min(host.count("."), 6)}')
    ext = re.search(r'\.(\w{2,5})(\?|$)', path)
    out |= {f'ext{ext.group(1) if ext else ""}', f'len{min(len(host) // 5, 9)}', f'dirs{min(path.count("/"), 6)}',
            f'plen{min(len(path) // 15, 8)}', f'hyphens{min(host.count("-"), 5)}',
            f'digits{min(sum(c.isdigit() for c in host), 8)}', f'query{"?" in path}'}
    return [int.from_bytes(hashlib.blake2b(p.encode(), digest_size=4).digest()) % SIZE for p in out]


@dataclass
class UrlModel:
    weights: np.ndarray
    bias: float
    limits: list[float]          # score to exceed for each of TIERS
    meta: dict = field(default_factory=dict)

    def score(self, t: Target) -> float:
        return float(self.weights[pieces(t)].sum()) + self.bias

    def weight(self, t: Target) -> float:
        value = self.score(t)
        limits = list(zip(self.limits, TIERS, strict=True))
        if on_shared_host(t):
            # We know few honest pages there, so the limits are less certain: only the strictest counts, for less.
            return TIERS[1][1] if value > limits[0][0] else 0.0
        return next((w for limit, (_, w) in limits if value > limit), 0.0)

    def save(self, path: Path | None = None) -> None:
        path = path or MODEL_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix('.tmp')
        with tmp.open('wb') as f:
            np.savez_compressed(f, version=VERSION, weights=self.weights.astype(np.float32), bias=self.bias,
                                limits=np.array(self.limits), meta=json.dumps(self.meta))
        os.replace(tmp, path)

    @classmethod
    def read(cls, path: Path) -> 'UrlModel':
        with np.load(path, allow_pickle=False) as d:
            if int(d['version']) != VERSION or d['weights'].shape != (SIZE,) or len(d['limits']) != len(TIERS):
                raise ValueError('address model of another version')
            return cls(d['weights'], float(d['bias']), [float(x) for x in d['limits']], json.loads(str(d['meta'])))


_loaded: tuple[tuple[int, int] | None, UrlModel | None] = (None, None)
_override: tuple[UrlModel | None] | None = None


def load() -> UrlModel | None:
    """The trained model, re-read when the file changes; None when there is none."""
    global _loaded
    if _override is not None:
        return _override[0]
    try:
        stat = MODEL_FILE.stat()
    except OSError:
        return None
    stamp = (stat.st_mtime_ns, stat.st_size)
    if stamp != _loaded[0]:
        try:
            _loaded = (stamp, UrlModel.read(MODEL_FILE))
        except Exception:   # zipfile, numpy and json each raise their own errors for a damaged file
            logger.warning('Ignoring unreadable %s', MODEL_FILE, exc_info=True)
            _loaded = (stamp, None)
    return _loaded[1]


@contextmanager
def using(model: UrlModel | None):
    """Judge with this model (or none) instead of the file."""
    global _override
    previous, _override = _override, (model,)
    try:
        yield
    finally:
        _override = previous


def address_signals(t: Target) -> list[Signal]:
    model = load()
    if model is None or not t.suffix or t.host.endswith(RESTRICTED) or brand_owned(t) or t.registrable in SHORTENERS:
        return []
    weight = model.weight(t)
    if not weight:
        return []
    return [Signal('url_model', weight, 'Adresin yazılışı, son günlerde bildirilen oltalama adreslerinin kalıbına benziyor (öğrenilmiş model).')]
