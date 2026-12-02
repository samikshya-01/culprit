"""Detection plane: behavioral fingerprints + changepoint detection.  Spec §2.3.

Structural signals only in Phase 0 (cheap, computed on every run). Your real
build adds the sampled tiers on top — embedding-distribution distances and
judge scores — *below* these in the evidence hierarchy (§3.1), never above.

CUSUM is implemented by hand (~20 lines) because "how does your detector
decide the onset?" is a question you answer with your own code, not a
library citation. Swap for `ruptures` later if you want PELT; keep this one
for the interview.
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass


@dataclass
class Reference:
    mean: float
    std: float
    n: int


def build_reference(series: list[tuple[int, float]], upto_seq: int) -> Reference:
    vals = [v for s, v in series if s <= upto_seq]
    mean = statistics.fmean(vals)
    std = statistics.pstdev(vals) if len(vals) > 1 else 0.0
    return Reference(mean, std, len(vals))


def zscore(window_vals: list[float], ref: Reference, eps: float = 0.05) -> float:
    if not window_vals:
        return 0.0
    return abs(statistics.fmean(window_vals) - ref.mean) / (ref.std + eps)


def cusum_onset(series: list[tuple[int, float]], ref: Reference,
                k: float = 0.5, h: float = 4.0) -> int | None:
    """One-sided CUSUM for a downward shift in the mean.

    k = slack (in std units) — shifts smaller than k*std are ignored;
    h = decision threshold (in std units).
    Onset estimate = first seq AFTER the last point where the statistic was
    still zero before the crossing (i.e. the first suspect run, not the last
    clean one).
    """
    std = ref.std + 0.05
    s, last_clean = 0.0, None
    for seq, v in series:
        drop = (ref.mean - v) / std - k
        s = max(0.0, s + drop)
        if s == 0.0:
            last_clean = seq
        if s > h:
            return (last_clean + 1) if last_clean is not None else seq
    return None


@dataclass
class NodeAnomaly:
    agent: str
    signal: str
    z: float
    anomalous: bool


def node_anomalies(store, agents_signals: dict[str, list[str]],
                   ref_upto: int, window: tuple[int, int],
                   z_threshold: float = 3.0) -> list[NodeAnomaly]:
    """Per-node anomaly scores: current window vs. pre-incident reference.
    Feeds Stage B graph screening (spec §3.2)."""
    out = []
    for agent, signals in agents_signals.items():
        for sig in signals:
            series = store.signal_series(agent, sig)
            ref = build_reference(series, ref_upto)
            cur = [v for s, v in series if window[0] <= s <= window[1]]
            z = zscore(cur, ref)
            out.append(NodeAnomaly(agent, sig, round(z, 2), z > z_threshold))
    return out
