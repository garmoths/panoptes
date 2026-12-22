"""Train the learned model on top of the rules (issue #8).

* **Data**: features of every usable sample (``engine.features``), computed from the stored
  page with the rules but without the model itself.
* **Fit**: gradient boosting with depth-1 trees, numpy only (no new dependency). Each round
  picks the single feature/threshold split with the largest Newton gain on the logistic
  loss. The result is additive per feature, so explanations are exact.
* **Calibration**: Platt scaling on out-of-fold margins (3 folds), so the probability is
  not the over-confident in-sample one.
* **Blend**: how much the model may move the rule score (0, 0.25, ... 1), chosen on the same
  out-of-fold predictions; one extra false alarm costs as much as two missed phish, like in
  weight training. 0 means the model only explains and never changes a risk.
* **Honest numbers**: the model is fitted on the tuning half only (held-out stays clean for
  ``dataset-eval``). A separate time-based check trains on older tuning samples and measures
  on the newest held-out samples, which is closer to "tomorrow's phishing" than a random split.
"""
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime

import numpy as np

from modules.engine import model as engine_model
from modules.engine.model import Model

from . import evaluate
from .store import Sample, Store

ROUNDS = 300
LEARNING_RATE = 0.1
BINS = 32
MIN_LEAF = 3
L2 = 1.0
FOLDS = 3
BLENDS = (0.0, 0.25, 0.5, 0.75, 1.0)
MIN_PER_CLASS = 30          # tuning samples per class before a model is worth fitting
MIN_TEST_PER_CLASS = 10     # newest held-out samples per class for the time-based check
TIME_SPLIT = 0.75           # older 75% train, newest 25% test
FALSE_ALARM_COST = 2.0
MAX_WEAKER = 0.02           # share of phishing that may slip from "dangerous" to "suspicious" with the model


@dataclass
class Row:
    sample: Sample
    x: dict[str, float]
    rule_risk: int
    circumstantial: bool = False    # the model may calm such a page but not raise it (engine/chain.py)

    @property
    def y(self) -> int:
        return self.sample.label


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1 / (1 + np.exp(-np.clip(z, -50, 50)))


def matrix(rows: list[Row], features: list[str]) -> np.ndarray:
    return np.array([[r.x.get(f, 0.0) for f in features] for r in rows], dtype=float).reshape(len(rows), len(features))


def fit_stumps(x: np.ndarray, y: np.ndarray, rounds: int = ROUNDS) -> tuple[float, list[tuple[int, float, float, float]]]:
    """Boosted depth-1 trees on the logistic loss (Newton steps, L2 on leaf values)."""
    p0 = float(np.clip(y.mean(), 1e-3, 1 - 1e-3))
    base = float(np.log(p0 / (1 - p0)))
    f = np.full(len(y), base)
    cands: list[tuple[int, float, np.ndarray]] = []
    for j in range(x.shape[1]):
        col = x[:, j]
        for t in np.unique(np.quantile(col, np.linspace(0, 1, BINS + 1)[1:-1])):
            left = col <= t
            if MIN_LEAF <= left.sum() <= len(col) - MIN_LEAF:
                cands.append((j, float(t), left))
    if not cands:
        return base, []
    masks = np.stack([m for _, _, m in cands], axis=1).astype(float)   # n x candidates
    n_left = masks.sum(axis=0)
    stumps = []
    for _ in range(rounds):
        p = _sigmoid(f)
        g, h = p - y, p * (1 - p)
        gl, hl = g @ masks, h @ masks
        gr, hr = g.sum() - gl, h.sum() - hl
        gain = gl ** 2 / (hl + L2) + gr ** 2 / (hr + L2)
        gain[(n_left < MIN_LEAF) | (len(y) - n_left < MIN_LEAF)] = -1
        best = int(np.argmax(gain))
        if gain[best] <= 1e-9:
            break
        vl = -LEARNING_RATE * gl[best] / (hl[best] + L2)
        vr = -LEARNING_RATE * gr[best] / (hr[best] + L2)
        j, t, left = cands[best]
        f += np.where(left, vl, vr)
        stumps.append((j, t, float(vl), float(vr)))
    return base, stumps


def _raw(x: np.ndarray, base: float, stumps: list[tuple[int, float, float, float]]) -> np.ndarray:
    out = np.full(len(x), base)
    for j, t, vl, vr in stumps:
        out += np.where(x[:, j] <= t, vl, vr)
    return out


def fit_platt(margin: np.ndarray, y: np.ndarray, steps: int = 200) -> tuple[float, float]:
    """p = sigmoid(a * margin + b) by Newton's method, with Platt's smoothed targets."""
    pos, neg = y.sum(), len(y) - y.sum()
    target = np.where(y == 1, (pos + 1) / (pos + 2), 1 / (neg + 2))
    a, b = 1.0, 0.0
    for _ in range(steps):
        p = _sigmoid(a * margin + b)
        g = p - target
        w = p * (1 - p) + 1e-9
        grad = np.array([(g * margin).sum(), g.sum()])
        hess = np.array([[(w * margin * margin).sum(), (w * margin).sum()], [(w * margin).sum(), w.sum()]]) + 1e-6 * np.eye(2)
        step = np.linalg.solve(hess, grad)
        a, b = a - step[0], b - step[1]
        if np.abs(step).max() < 1e-8:
            break
    return float(a), float(b)


def blended(rule: np.ndarray, prob: np.ndarray, blend: float, weak: np.ndarray) -> np.ndarray:
    risk = np.minimum((1 - blend) * rule + blend * 100 * prob, 99)
    return np.where(weak, np.minimum(risk, rule), risk)


def rates(y: np.ndarray, risk: np.ndarray) -> dict:
    p, n = risk[y == 1], risk[y == 0]

    def frac(xs: np.ndarray, thr: int) -> float:
        return round(float((xs >= thr).mean()), 4) if len(xs) else 0.0
    return {'phishing': int(len(p)), 'legit': int(len(n)), 'detection_30': frac(p, 30), 'false_positive_30': frac(n, 30),
            'detection_60': frac(p, 60), 'false_positive_60': frac(n, 60)}


def _cost(r: dict) -> float:
    return (1 - r['detection_30']) + FALSE_ALARM_COST * r['false_positive_30']


def _fold(url: str) -> int:
    return int(hashlib.sha256(('fold:' + url).encode()).hexdigest(), 16) % FOLDS


def train(rows: list[Row], meta: dict | None = None) -> Model:
    """Features, stumps, out-of-fold calibration and blend for these rows."""
    features = sorted({f for r in rows for f in r.x})
    x, y = matrix(rows, features), np.array([r.y for r in rows], dtype=float)
    rule = np.array([r.rule_risk for r in rows], dtype=float)
    weak = np.array([r.circumstantial for r in rows], dtype=bool)
    folds = np.array([_fold(r.sample.url) for r in rows])
    oof = np.zeros(len(rows))
    for k in range(FOLDS):
        test = folds == k
        if test.all() or not test.any() or len(set(y[~test])) < 2:
            continue
        base_k, stumps_k = fit_stumps(x[~test], y[~test])
        oof[test] = _raw(x[test], base_k, stumps_k)
    platt = fit_platt(oof, y)
    prob = _sigmoid(platt[0] * oof + platt[1])
    scores = {b: rates(y, blended(rule, prob, b, weak)) for b in BLENDS}
    blend = min(BLENDS, key=lambda b: (round(_cost(scores[b]), 6), b))
    base, stumps = fit_stumps(x, y)
    per_feature = np.zeros((len(rows), len(features)))
    for j, t, vl, vr in stumps:
        per_feature[:, j] += np.where(x[:, j] <= t, vl, vr)
    centers = per_feature.mean(axis=0) if len(rows) else np.zeros(len(features))
    used = sorted({j for j, *_ in stumps})
    remap = {j: i for i, j in enumerate(used)}
    # Keep only features some tree uses; fold the centring constant into the base.
    return Model([features[j] for j in used], [(remap[j], t, vl, vr) for j, t, vl, vr in stumps],
                 base + float(centers.sum()), [float(centers[j]) for j in used], platt, blend,
                 {**(meta or {}), 'blend_scores': {str(b): s for b, s in scores.items()}, 'rows': len(rows)})


def evaluate_model(m: Model, rows: list[Row]) -> dict:
    y = np.array([r.y for r in rows], dtype=float)
    rule = np.array([r.rule_risk for r in rows], dtype=float)
    prob = np.array([m.probability(r.x) for r in rows])
    return {'rules': rates(y, rule), 'model_only': rates(y, np.round(100 * prob)), 'combined': rates(y, blended(rule, prob, m.blend, np.array([r.circumstantial for r in rows], dtype=bool)))}


def rows_for(samples: list[Sample]) -> list[Row]:
    # Kits and risky networks from the tuning half only, exactly like evaluation.
    with evaluate.learned_from_tuning(samples):
        return [Row(s, *evaluate.features_for(s)) for s in samples]


def time_split(rows: list[Row]) -> tuple[list[Row], list[Row]]:
    """Older tuning rows to train on, newest held-out rows to test on."""
    times = sorted(r.sample.captured_at for r in rows)
    if not times:
        return [], []
    cutoff = times[min(int(len(times) * TIME_SPLIT), len(times) - 1)]
    train_rows = [r for r in rows if r.sample.captured_at < cutoff and not evaluate.held_out(r.sample.url)]
    test_rows = [r for r in rows if r.sample.captured_at >= cutoff and evaluate.held_out(r.sample.url)]
    return train_rows, test_rows


@dataclass
class Report:
    model: Model | None
    reason: str
    time_check: dict | None
    held_out: dict | None


def _enough(rows: list[Row], need: int) -> bool:
    return min(sum(r.y == 1 for r in rows), sum(r.y == 0 for r in rows)) >= need


def build(store: Store | None = None) -> Report:
    samples = evaluate.usable(store or Store())
    rows = rows_for(samples)
    tune = [r for r in rows if not evaluate.held_out(r.sample.url)]
    held = [r for r in rows if evaluate.held_out(r.sample.url)]
    if not _enough(tune, MIN_PER_CLASS):
        return Report(None, f'Yetersiz veri: ayarlama yarısında her sınıftan en az {MIN_PER_CLASS} örnek gerekiyor '
                            f'({sum(r.y == 1 for r in tune)} oltalama, {sum(r.y == 0 for r in tune)} meşru var).', None, None)
    time_check = None
    old, new = time_split(rows)
    if _enough(old, MIN_PER_CLASS // 2) and _enough(new, MIN_TEST_PER_CLASS):
        time_check = {'train': len(old), 'test': len(new), 'cutoff': new[0].sample.captured_at[:10] if new else None,
                      **evaluate_model(train(old), new)}
    m = train(tune, {'trained_at': datetime.now(UTC).isoformat(timespec='seconds'), 'samples': len(tune), 'time_check': time_check})
    held_scores = evaluate_model(m, held) if held else None
    m.meta['held_out'] = held_scores
    return Report(m, '', time_check, held_scores)


def accepted(r: Report) -> bool:
    """Issue #8's bar: false alarms at least halve and detection does not drop, on the time-based check."""
    if not r.time_check:
        return False
    rules, combined = r.time_check['rules'], r.time_check['combined']
    fp_ok = combined['false_positive_30'] <= rules['false_positive_30'] / 2 if rules['false_positive_30'] else combined['false_positive_30'] == 0
    return fp_ok and combined['detection_30'] >= rules['detection_30']


def helps(m: Model) -> bool:
    """For unattended training: on unseen tuning folds the blend beats the rules alone and adds no false alarm."""
    rules, blend = m.meta['blend_scores'][str(BLENDS[0])], m.meta['blend_scores'][str(m.blend)]
    return _cost(blend) < _cost(rules) and all(blend[k] <= rules[k] for k in ('false_positive_30', 'false_positive_60')) \
        and blend['detection_60'] >= rules['detection_60'] - MAX_WEAKER


def save(m: Model) -> None:
    engine_model.MODEL_FILE.parent.mkdir(parents=True, exist_ok=True)
    engine_model.MODEL_FILE.write_text(json.dumps(m.to_json(), indent=1, ensure_ascii=False) + '\n', encoding='utf-8')


def describe(r: Report) -> str:
    if r.model is None:
        return r.reason

    def line(name: str, s: dict) -> str:
        return (f"  {name:14} yakalama %{100 * s['detection_30']:.1f}  yanlış alarm %{100 * s['false_positive_30']:.1f}"
                f"   [{s['phishing']} oltalama, {s['legit']} meşru]")
    out = [f'Model: {len(r.model.stumps)} ağaç, {len(r.model.features)} özellik, karışım oranı {r.model.blend:g}'
           f' (0 = sadece açıklar, 1 = sadece model).']
    for title, block in (('Zaman bazlı kontrol (eski günlerle eğit, en yeni günlerde ölç)', r.time_check),
                         ('Ayrılmış yarı (eğitimde görülmedi)', r.held_out)):
        out += ['', title + ':']
        if not block:
            out.append('  (yeterli örnek yok)')
            continue
        out += [line('kurallar', block['rules']), line('sadece model', block['model_only']), line('birlikte', block['combined'])]
    out += ['', 'Sonuç: ' + ('kabul ölçütü sağlandı (yanlış alarm en az yarıya indi, yakalama düşmedi).' if accepted(r)
                             else 'kabul ölçütü sağlanmadı; --force olmadan dosya yazılmaz.')]
    return '\n'.join(out)
