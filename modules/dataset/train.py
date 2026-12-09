"""Learn per-signal weights from the collected dataset.

The engine stays the same additive, explainable model: risk = 100 * (1 - exp(-sum(w) / K)).
Training only moves each signal's weight ``w`` so that this formula, read as a probability
of phishing, matches the labels (binary cross-entropy). An L2 pull towards the current
hand-set weights keeps rarely seen signals where a human put them; signals seen in fewer
than ``MIN_SUPPORT`` samples are never changed. Fitting uses the tuning half only; the
held-out half decides whether the new weights are worth applying.
"""
import json
from dataclasses import dataclass
from datetime import UTC, datetime

import numpy as np

from modules.engine import kits as engine_kits
from modules.engine import network_signals as engine_net
from modules.engine import score as engine
from modules.engine import visual as engine_visual

from . import evaluate
from .store import Sample, Store

MIN_SUPPORT = 8         # samples a signal must appear in before its weight may move
PRIOR = 0.02            # strength of the pull towards the hand-set weight
LIMIT = 80.0            # |weight| cap, same order as the strongest hand-set signals
STEPS = 4000
LR = 2.0


@dataclass
class Proposal:
    weights: dict[str, float]           # code -> new weight (only signals that changed)
    base: dict[str, float]              # code -> hand-set weight
    support: dict[str, tuple[int, int]]  # code -> (legit count, phishing count)
    before: dict
    after: dict
    samples: int

    @property
    def improves(self) -> bool:
        b, a = self.before['held_out'], self.after['held_out']
        gain = a['detection_30'] - b['detection_30']
        cost = a['false_positive_30'] - b['false_positive_30']
        return gain - 2 * cost > 0  # one extra false alarm costs as much as two missed phish


def _matrix(rows: list[tuple[Sample, list]], codes: list[str]) -> np.ndarray:
    idx = {c: i for i, c in enumerate(codes)}
    x = np.zeros((len(rows), len(codes)))
    for r, (_, sigs) in enumerate(rows):
        for s in sigs:
            x[r, idx[s.code]] = 1.0
    return x


def fit(x: np.ndarray, y: np.ndarray, w0: np.ndarray, free: np.ndarray, k: float = engine.K) -> np.ndarray:
    """Gradient descent on BCE of p = 1 - exp(-softplus(x @ w) / k), with an L2 prior on w - w0."""
    w = w0.copy()
    n = max(len(y), 1)
    for _ in range(STEPS):
        t = x @ w
        s = np.logaddexp(0, t)                       # smooth max(t, 0)
        e = np.exp(-s / k)
        p = np.clip(1 - e, 1e-4, 1 - 1e-4)
        dl_dp = (p - y) / (p * (1 - p))
        dp_dt = e / k / (1 + np.exp(-t))             # d softplus = sigmoid
        grad = x.T @ (dl_dp * dp_dt) / n + 2 * PRIOR * (w - w0) / k
        w = np.clip(w - LR * grad * free, -LIMIT, LIMIT)
    return w


def propose(store: Store | None = None) -> Proposal:
    store = store or Store()
    samples = evaluate.usable(store)
    # Signals with the hand-set weights, so the prior pulls towards what a human chose; kits come
    # from the tuning half only, like in evaluation.
    with engine_kits.using(evaluate.tuning_kits(samples)), engine_net.using_risky(*evaluate.tuning_networks(samples)), \
            engine_visual.using(evaluate.tuning_visuals(samples)):
        rows = [(s, evaluate.signals_for(s, learned=False, model=False)) for s in samples]
    base: dict[str, float] = {}
    support: dict[str, list[int]] = {}
    for s, sigs in rows:
        for sig in sigs:
            base.setdefault(sig.code, sig.weight)
            support.setdefault(sig.code, [0, 0])[s.label] += 1
    codes = sorted(base)
    tune = [r for r in rows if not evaluate.held_out(r[0].url)]
    x = _matrix(tune, codes)
    y = np.array([s.label for s, _ in tune], dtype=float)
    w0 = np.array([base[c] for c in codes])
    free = np.array([float(sum(support[c]) >= MIN_SUPPORT) for c in codes])
    w = fit(x, y, w0, free) if len(tune) else w0
    new = {c: round(float(v), 1) for c, v in zip(codes, w, strict=True) if abs(v - base[c]) >= 0.5}

    def scored(weights: dict[str, float]) -> list[evaluate.Scored]:
        out = []
        for s, sigs in rows:
            total = sum(weights.get(g.code, g.weight) for g in sigs)
            out.append(evaluate.Scored(s, sigs, engine.squash(total), evaluate.held_out(s.url)))
        return out

    return Proposal(new, base, {c: (v[0], v[1]) for c, v in support.items()},
                    evaluate.report(scored({})), evaluate.report(scored(new)), len(samples))


def apply(p: Proposal) -> None:
    """Write the learned weights where the engine reads them (reviewable in git)."""
    engine.WEIGHTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    engine.WEIGHTS_FILE.write_text(json.dumps({
        'trained_at': datetime.now(UTC).isoformat(timespec='seconds'),
        'samples': p.samples,
        'held_out_before': p.before['held_out'],
        'held_out_after': p.after['held_out'],
        'weights': dict(sorted(p.weights.items())),
    }, indent=2, ensure_ascii=False) + '\n')


def describe(p: Proposal) -> str:
    def line(name: str, r: dict) -> str:
        return (f"  {name:8} yakalama %{100 * r['detection_30']:.1f}  yanlış alarm %{100 * r['false_positive_30']:.1f}"
                f"   (tehlikeli eşiği: %{100 * r['detection_60']:.1f} / %{100 * r['false_positive_60']:.1f})"
                f"   [{r['phishing']} oltalama, {r['legit']} meşru]")
    out = [f'{p.samples} örnek; ölçüm ayrılmış yarıda (eğitimde görülmedi):',
           line('önce', p.before['held_out']), line('sonra', p.after['held_out']), '',
           '  sinyal                 elle   öğrenilen   (meşru / oltalama)']
    for code, w in sorted(p.weights.items(), key=lambda kv: -abs(kv[1] - p.base[kv[0]])):
        legit, phish = p.support[code]
        out.append(f'  {code:22} {p.base[code]:6.1f}  →  {w:6.1f}     ({legit} / {phish})')
    if not p.weights:
        out.append('  (değişen puan yok: veri henüz yeterli değil ya da elle verilen puanlar zaten iyi)')
    out += ['', 'Sonuç: ' + ('yeni puanlar ayrılmış yarıda daha iyi.' if p.improves else 'yeni puanlar ayrılmış yarıda daha iyi DEĞİL; uygulanmamalı.')]
    return '\n'.join(out)
