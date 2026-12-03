"""Baselines: fixed rules (attack knowledge only) and generic change detectors
(behaviour model only). They receive exactly the same per-flow input as LAGuard:
the client-to-server IAT series for lag switches, the per-packet losses for DDoS.
"""
from __future__ import annotations

import math

import numpy as np

from . import config as C


# ---------------------------------------------------------------------------
# Rule-based, lag switch
# ---------------------------------------------------------------------------
def fixed_gap(t, dt, G):
    """Patent rule: alert on every gap of at least G seconds."""
    return t[dt >= G]


def fixed_gap_burst(t, dt, G, theta, m=C.BURST_M):
    """Gap >= G followed by m packets that all arrive less than theta seconds apart."""
    n = len(dt)
    below = np.concatenate(([0], np.cumsum(dt < theta)))
    gaps = np.flatnonzero(dt >= G)
    gaps = gaps[gaps + m < n]                         # the m packets must exist
    ok = (below[gaps + 1 + m] - below[gaps + 1]) == m
    return t[gaps[ok]]


# ---------------------------------------------------------------------------
# Rule-based, DDoS
# ---------------------------------------------------------------------------
def window_sum(t, v, W):
    """Sum of v over the last W seconds (t - W, t] at every packet."""
    cum = np.concatenate(([0.0], np.cumsum(v)))
    lo = np.searchsorted(t, t - W, side="right")
    return cum[1:] - cum[lo]


def fixed_loss_rate(t, lost, expected, W, r):
    """Alert while the loss fraction of the last W seconds is at least r."""
    sl, se = window_sum(t, lost, W), window_sum(t, expected, W)
    with np.errstate(divide="ignore", invalid="ignore"):
        return (sl > 0) & (np.where(se > 0, sl / se, 0.0) >= r)


# ---------------------------------------------------------------------------
# Statistical: standardisation, CUSUM, probabilistic CUSUM, EWMA
# ---------------------------------------------------------------------------
def standardise_iat(x, calib=C.CALIB):
    """(x - median) / (1.4826 MAD) over the flow's first `calib` observations, applied
    to the observations after them; scale 10 % of |median| if the MAD is ~0."""
    if len(x) <= calib:
        return None
    b = x[:calib]
    center = float(np.median(b))
    scale = float(1.4826 * np.median(np.abs(b - center)))
    if not math.isfinite(scale) or scale <= np.finfo(float).eps * max(1.0, abs(center)):
        scale = max(abs(center) * 0.10, np.finfo(float).eps)
    return (x[calib:] - center) / scale


def standardise_loss(x, calib=C.CALIB, floor=C.LOSS_STD_FLOOR):
    """Same for the loss fraction, with the scale floored at `floor`."""
    if len(x) <= calib:
        return None
    b = x[:calib]
    center = float(np.median(b))
    scale = max(float(1.4826 * np.median(np.abs(b - center))), floor)
    return (x[calib:] - center) / scale


def cusum_alarms(increments, h):
    """Indices where S = max(0, S + increment) exceeds h; S restarts at 0 after an alarm.

    CUSUM (Page): increment = z - k.  Probabilistic CUSUM: increment = s z - s^2 / 2.
    Computed in blocks with cumulative sums (same result as the recursion, much
    faster); the block grows while there is no alarm."""
    out, s, n, S0, size = [], 0, len(increments), 0.0, 32
    while s < n:
        e = min(n, s + size)
        D = S0 + np.cumsum(increments[s:e])
        S = D - np.minimum.accumulate(np.minimum(D, 0.0))
        hit = np.flatnonzero(S > h)
        if hit.size:
            a = s + int(hit[0])
            out.append(a)
            s, S0, size = a + 1, 0.0, 32
        else:
            S0, s, size = float(S[-1]), e, min(size * 2, 8192)
    return out


def ewma(z, dt, tau):
    """Time-aware EWMA: stat_i = a_i z_i + (1 - a_i) stat_{i-1}, a_i = 1 - exp(-dt_i/tau)."""
    a = (-np.expm1(-dt / tau)).tolist()
    out, s = [0.0] * len(z), 0.0
    for i, zi in enumerate(z.tolist()):
        s = a[i] * zi + (1.0 - a[i]) * s
        out[i] = s
    return np.asarray(out)
