"""LAGuard_LS: lag-switch detection from the client-to-server packet stream.

Behaviour model (gap stage)
    For every half-life tau_G, a time-aware EWMA profile of the log inter-arrival
    time x = log(dt + eps) learns the flow's normal sending pattern. A gap
    (dt >= T_GAP_MIN) is scored against the profile *before* the profile learns it:
        z = (x - m) / max(sd, MIN_STD)
    and is a gap candidate when z > k_G. The profile is used only once it is ready
    (>= WARMUP_PACKETS samples, enough effective samples for the flow's rate, and
    the flow older than T_WARM_MIN). Silences longer than IDLE_RESET are scored but
    not learned.

Knowledge module (burst stage)
    A lag switch holds the client's packets and releases them at once: the gap is
    followed by a burst of packets whose IAT is far below normal, then the flow
    returns to normal. For every half-life tau_B, a fast EWMA m_B of the log-IAT of
    non-gap packets tracks the current pace. After a gap candidate:
      * the client's sending rate r is estimated from its sequence numbers over the
        RATE_WINDOW seconds before the gap, so N = r * gap packets are expected to
        have been held;
      * the burst window holds the packets whose sequence number is within
        WINDOW_FACTOR * N of the last packet before the gap;
      * the RECOVERY_PACKETS packets after the window must all be back to normal
        (|x - m| <= RECOVERY_K * sd, with the gap profile's pre-gap reference).
    The burst depth is d = (m - min m_B over the window) / sd, and the candidate is
    confirmed (an alert, at the time of the gap) when d > k_B.

One pass over a flow computes the gap score of every candidate for every tau_G and
its depth for every tau_B; any (k_G, k_B) thresholds are then applied without
re-reading the packets.
"""
from __future__ import annotations

import math
from collections import deque

import numpy as np

from . import config as C

LN2 = math.log(2)


def _required_samples(mu, tau):
    """Rate-aware effective sample count for a profile of half-life tau, capped at half
    the count it can reach at the flow's mean IAT mu."""
    mean_dt = mu if (mu is not None and math.isfinite(mu) and mu > 0) else max(C.EPS, tau)
    x = math.log(2.0) * mean_dt / tau
    denom = -math.expm1(-x) if x < 700 else 1.0
    return min(C.N_EFF_MIN, 0.5 * (1.0 / max(denom, 1e-15)))


class GapProfile:
    """Time-aware EWMA mean/variance of the log-IAT, with a decayed sample count."""
    __slots__ = ("tau", "m", "v", "n", "n_eff")

    def __init__(self, tau):
        self.tau, self.m, self.v, self.n, self.n_eff = tau, None, 0.0, 0, 0.0

    def ready(self, t, first_t, mu):
        return (self.n >= C.WARMUP_PACKETS and self.m is not None
                and self.n_eff >= _required_samples(mu, self.tau) and t - first_t >= C.T_WARM_MIN)

    def update(self, x, dt, learn=True):
        decay = math.exp(-math.log(2) * dt / self.tau)
        self.n_eff = self.n_eff * decay + 1.0
        if learn:
            if self.m is None:
                self.m, self.v = x, 0.0
            else:
                alpha = 1.0 - decay
                old = self.m
                self.m += alpha * (x - old)
                self.v = (1.0 - alpha) * (self.v + alpha * (x - old) ** 2)
        self.n += 1


class _Candidate:
    """A gap waiting for its burst window and recovery check."""
    __slots__ = ("t", "j", "z", "m", "sd", "seq0", "window", "limit", "seen", "after", "mins")

    def __init__(self, t, j, z, m, sd, seq0, n_expected, n_bursts):
        self.t, self.j, self.z, self.m, self.sd = t, j, z, m, sd
        self.seq0 = seq0
        self.window = int(math.ceil(C.WINDOW_FACTOR * n_expected))   # sequence offsets in the window
        self.limit = int(4 * n_expected) + 50                       # window must close within this
        self.seen, self.after = 0, None
        self.mins = [math.inf] * n_bursts                           # min m_B per tau_B in the window


def scan_flow(flow, tau_G, tau_B, k_min):
    """One pass over a flow's client-to-server packets.

    Returns a dict of numpy arrays:
      obs_t, obs_dt, obs_x   every scored packet (playing phase, first packet skipped):
                             time, IAT, log-IAT (input of the lag-switch baselines)
      gap_t, gap_j, gap_z    every gap with z > 0 for profile j = index in tau_G
                             (the behaviour model alone alerts when z > k_G)
      cand_t, cand_j, cand_z, cand_depth
                             gap candidates with z > k_min whose burst was confirmed,
                             depth[:, b] for tau_B[b] (LAGuard_LS alerts when z > k_G
                             and depth > k_B)
    """
    t, seq, playing = flow.t, flow.seq.tolist(), flow.playing.tolist()
    H, B = len(tau_G), len(tau_B)
    obs_t, obs_dt, obs_x = [], [], []
    gaps, cands = [], []
    if len(t) == 0:
        return _arrays(obs_t, obs_dt, obs_x, gaps, cands, B)
    t = t.tolist()

    profiles = [GapProfile(tau) for tau in tau_G]
    mu = None                                  # raw mean IAT (half-life TAU_MU)
    first_t = last_t = t[0]
    seq_cur = seq[0]
    m_B = [None] * B                           # burst profiles
    pending, history = [], deque()             # open candidates; (t, seq) of recent packets
    for i in range(1, len(t)):
        ti = t[i]
        seq_prev, seq_cur = seq_cur, seq[i]
        if not playing[i]:                     # warm-up packets only advance the clock
            last_t = ti
            continue
        dt = max(0.0, ti - last_t)
        idle = dt > C.IDLE_RESET
        x = math.log(dt + C.EPS)
        obs_t.append(ti)
        obs_dt.append(dt)
        obs_x.append(x)

        # gap stage: score against each profile before it learns this packet
        refs = None
        if dt >= C.T_GAP_MIN:
            refs = []
            for j, p in enumerate(profiles):
                if p.ready(ti, first_t, mu):
                    m, sd = float(p.m), max(math.sqrt(max(p.v, 0.0)), C.MIN_STD)
                    z = (x - m) / sd
                    if z > 0:
                        gaps.append((ti, j, z))
                    refs.append((m, sd, z))
                else:
                    refs.append(None)

        # burst profiles learn non-gap packets only
        if not (dt >= C.T_GAP_MIN or idle):
            for b in range(B):
                if m_B[b] is None:
                    m_B[b] = x
                else:
                    m_B[b] += (1.0 - 2.0 ** (-dt / tau_B[b])) * (x - m_B[b])

        # open candidates: inside the burst window, then the recovery check
        still = []
        for c in pending:
            if c.after is None:
                if c.seen >= c.limit:
                    continue                                     # window never closed
                c.seen += 1
                offset = (seq_cur - c.seq0) % C.SEQ_MOD
                if C.SEQ_MOD // 2 >= offset > c.window:
                    c.after = 0                                  # first packet after the window
                else:
                    for b in range(B):
                        if m_B[b] is not None and m_B[b] < c.mins[b]:
                            c.mins[b] = m_B[b]
                    still.append(c)
                    continue
            if abs(x - c.m) > C.RECOVERY_K * c.sd:
                continue                                         # no return to normal
            c.after += 1
            if c.after >= C.RECOVERY_PACKETS:
                cands.append((c.t, c.j, c.z, [(c.m - mn) / c.sd if math.isfinite(mn) else -math.inf
                                              for mn in c.mins]))
            else:
                still.append(c)
        pending = still

        # new candidates: needs the sending rate before the gap
        if refs is not None:
            t0 = ti - dt
            while history and history[0][0] < t0 - C.RATE_WINDOW:
                history.popleft()
            rate = None
            if len(history) >= 2:
                ta, sa = history[0]
                if history[-1][0] - ta > 0.5 * C.RATE_WINDOW and t0 > ta:
                    r = ((seq_prev - sa) % C.SEQ_MOD) / (t0 - ta)
                    rate = r if r > 0 else None
            if rate is not None:
                for j, ref in enumerate(refs):
                    if ref is not None and ref[2] > k_min:
                        m, sd, z = ref
                        pending.append(_Candidate(ti, j, z, m, sd, seq_prev, rate * dt, B))
        history.append((ti, seq_cur))

        # the profiles learn this packet
        for p in profiles:
            p.update(x, dt, learn=not idle)
        if mu is None:
            mu = dt
        else:
            a = 1 - math.exp(-LN2 * dt / max(C.TAU_MU, C.EPS))
            mu = mu + a * (dt - mu)
        last_t = ti
    return _arrays(obs_t, obs_dt, obs_x, gaps, cands, B)       # unfinished candidates are dropped


def _arrays(obs_t, obs_dt, obs_x, gaps, cands, B):
    g = np.asarray(gaps, dtype=float).reshape(-1, 3)
    return dict(obs_t=np.asarray(obs_t), obs_dt=np.asarray(obs_dt), obs_x=np.asarray(obs_x),
                gap_t=g[:, 0], gap_j=g[:, 1].astype(int), gap_z=g[:, 2],
                cand_t=np.array([c[0] for c in cands], dtype=float),
                cand_j=np.array([c[1] for c in cands], dtype=int),
                cand_z=np.array([c[2] for c in cands], dtype=float),
                cand_depth=np.array([c[3] for c in cands], dtype=float).reshape(-1, B))


def gapburst_alerts(scan, j, b, k_G, k_B):
    """LAGuard_LS alert times: gap candidate of profile j with z > k_G, burst depth > k_B."""
    ok = (scan["cand_j"] == j) & (scan["cand_z"] > k_G) & (scan["cand_depth"][:, b] > k_B)
    return scan["cand_t"][ok]


def adaptive_gap_alerts(scan, j, k_G):
    """Behaviour model alone: every gap of profile j with z > k_G is an alert."""
    return scan["gap_t"][(scan["gap_j"] == j) & (scan["gap_z"] > k_G)]
