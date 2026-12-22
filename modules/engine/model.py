"""The optional learned model on top of the rules (issue #8).

Gradient boosting with depth-1 trees ("stumps"): every tree looks at one feature, so the
model's log-odds is a sum of one curve per feature. That makes the explanation exact,
not approximated: a feature's contribution is its curve's value for this page minus the
curve's average over the training data (the same quantity SHAP estimates for deeper
trees). Training lives in ``modules/dataset/model.py``; this module only reads the file.

The model never decides alone. Its calibrated probability is blended with the rule
score (``blend`` was chosen on training data) and shows up as one more signal,
``ml_model``, whose weight moves the total to the blended risk and whose reason names
the three features that pushed hardest. Without ``data/engine/model.json`` nothing
changes: the engine runs on rules exactly as before.
"""
import json
import logging
import math
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from app.config import DATA_DIR

from .features import label
from .signals import Signal

logger = logging.getLogger(__name__)

MODEL_FILE = DATA_DIR / 'engine' / 'model.json'
VERSION = 1


@dataclass
class Model:
    features: list[str]
    stumps: list[tuple[int, float, float, float]]   # (feature index, threshold, value if x <= t, value if x > t)
    base: float                                      # log-odds of the average page
    centers: list[float]                             # mean contribution of each feature over training data
    platt: tuple[float, float]                       # p = sigmoid(a * margin + b)
    blend: float                                     # final = (1 - blend) * rule risk + blend * model risk
    meta: dict

    def contributions(self, x: dict[str, float]) -> dict[str, float]:
        """Exact per-feature log-odds contribution, centred on the training average."""
        out = [0.0] * len(self.features)
        for i, t, left, right in self.stumps:
            out[i] += left if x.get(self.features[i], 0.0) <= t else right
        return {f: v - c for f, v, c in zip(self.features, out, self.centers, strict=True) if abs(v - c) > 1e-9}

    def margin(self, x: dict[str, float]) -> float:
        return self.base + sum(self.contributions(x).values())

    def probability(self, x: dict[str, float]) -> float:
        a, b = self.platt
        z = a * self.margin(x) + b
        return 1 / (1 + math.exp(-max(min(z, 50), -50)))

    def to_json(self) -> dict:
        return {'version': VERSION, 'features': self.features, 'stumps': [list(s) for s in self.stumps], 'base': self.base,
                'centers': self.centers, 'platt': list(self.platt), 'blend': self.blend, 'meta': self.meta}

    @classmethod
    def from_json(cls, data: dict) -> 'Model':
        if data.get('version') != VERSION:
            raise ValueError(f"model version {data.get('version')} != {VERSION}")
        return cls(list(data['features']), [(int(i), float(t), float(lv), float(rv)) for i, t, lv, rv in data['stumps']],
                   float(data['base']), [float(c) for c in data['centers']], (float(data['platt'][0]), float(data['platt'][1])),
                   float(data['blend']), dict(data.get('meta') or {}))


_loaded: tuple[float, Model | None] = (-1.0, None)


_override: tuple[Model | None] | None = None


@contextmanager
def using(model: Model | None):
    """Judge with this model (or none) instead of the file."""
    global _override
    previous, _override = _override, (model,)
    try:
        yield
    finally:
        _override = previous


def load(path: Path | None = None) -> Model | None:
    """The trained model, reloaded when the file changes; None when there is none (or it is unreadable)."""
    global _loaded
    if _override is not None:
        return _override[0]
    path = path or MODEL_FILE
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    if mtime != _loaded[0]:
        try:
            _loaded = (mtime, Model.from_json(json.loads(path.read_text(encoding='utf-8'))))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            logger.warning('model file %s ignored: %s', path, exc)
            _loaded = (mtime, None)
    return _loaded[1]


def _value(name: str, v: float) -> str:
    if name.startswith('sig:') or v in (0.0, 1.0) and name not in ('forms', 'inputs', 'scripts', 'iframes', 'url_words', 'host_hyphens'):
        return ''
    if name == 'domain_age_days':
        return ' (bilinmiyor)' if v < 0 else f' ({v:.0f} gün)'
    if name == 'text_length':
        return f' (~{math.expm1(v):.0f} karakter)'
    return f' ({v:g})' if v == int(v) else f' ({v:.2f})'


def explain(model: Model, x: dict[str, float], k: int = 3) -> list[tuple[str, float]]:
    """The ``k`` features that moved this decision most, in the direction the model leans."""
    contrib = model.contributions(x)
    leaning_phish = model.margin(x) >= model.base
    ranked = sorted(((f, c) for f, c in contrib.items() if (c > 0) == leaning_phish), key=lambda fc: -abs(fc[1]))
    return ranked[:k]


def reason(model: Model, x: dict[str, float], risk: int) -> str:
    top = explain(model, x)
    if not top:
        return f'Öğrenilmiş model bu sayfaya %{risk} risk veriyor.'
    lean = 'riski artıran' if top[0][1] > 0 else 'riski azaltan'
    parts = ', '.join(label(f) + _value(f, x.get(f, 0.0)) for f, _ in top)
    return f'Öğrenilmiş model bu sayfaya %{risk} risk veriyor; en çok {lean} özellikler: {parts}.'


def model_signal(model: Model, x: dict[str, float], rule_total: float, k: float) -> Signal:
    """A signal whose weight moves the rule total to the blended risk, explained by the model's top features."""
    p = model.probability(x)
    model_risk = round(100 * p)
    rule_risk = 100 * (1 - math.exp(-max(rule_total, 0.0) / k))
    blended = min((1 - model.blend) * rule_risk + model.blend * 100 * p, 99.0)
    target = -k * math.log(1 - blended / 100)
    return Signal('ml_model', round(target - rule_total, 2), reason(model, x, model_risk))
