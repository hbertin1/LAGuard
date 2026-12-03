"""LAGuard_DDoS: DoS-victim detection from packet loss in both directions.

Loss inference (server side, from the client's packets only)
    client->server: gaps in the client's sequence numbers (Seq);
    server->client: the client's acknowledgements (AckedSeq + history bit field)
    report which server packets it did not receive.

Behaviour model: LossDecay counter
    S <- 2^(-dt/tau) S + lost_c2s + lost_s2c, over playing time. Its threshold adapts
    to the flow's normal loss: h = max(h_min, m_S + k sigma_S), where m_S and sigma_S
    are a continuous-time EWMA (half-life TAU_BASE) of S(t) and S(t)^2, integrated in
    closed form between loss-carrying packets (where S only decays), taken before the
    current packet and frozen while S >= h (an attack does not raise its own
    threshold). h_min = R_MIN tau / ln 2 is the counter's level under R_MIN lost
    packets per second.

Knowledge module (safeguards)
    * downlink guard: >= MIN_S2C_SHARE of S comes from server->client loss (a flood on
      the victim's link drops the server's packets, which the client's ACKs report);
    * persistence: S has not decreased for NONRECOVERY seconds.
Fixed guards for every DDoS detector: flow older than T_WARM_MIN, not the packet
ending an idle gap, >= MIN_LOST_IN_WINDOW lost packets in the last LOSS_WINDOW
seconds, not within END_GUARD of the flow's end.
"""
from __future__ import annotations

import math
from collections import deque

import numpy as np

from . import config as C

PATHS = ("c2s", "s2c")


# ---------------------------------------------------------------------------
# Loss inference
# ---------------------------------------------------------------------------
def c2s_loss(seq):
    """(accepted, lost) per packet from the client's sequence numbers.

    The first MIN_ESTABLISHED packets are a warm-up; afterwards a packet with a newer
    sequence number is accepted and reveals delta - 1 lost packets. Late and duplicate
    packets are not accepted."""
    n = len(seq)
    accepted, lost = np.zeros(n, dtype=bool), np.full(n, np.nan)
    if n <= C.MIN_ESTABLISHED:
        return accepted, lost
    prev = int(seq[C.MIN_ESTABLISHED]) % C.SEQ_MOD
    for i in range(C.MIN_ESTABLISHED + 1, n):
        cur = int(seq[i]) % C.SEQ_MOD
        delta = (cur - prev) % C.SEQ_MOD
        if delta == 0:
            continue
        if delta <= C.SEQ_MOD // 2:
            accepted[i], lost[i], prev = True, delta - 1, cur
    return accepted, lost


def s2c_loss(acked_seq, history, history_count):
    """(accepted, lost) per packet from the client's acknowledgements.

    UE semantics (FNetPacketNotify): history bit k (LSB first, 32 bits per word) is the
    delivery status of server packet AckedSeq - k. A newer AckedSeq covers the packets
    since the previous one; those whose bit is 0 were lost. An ACK is used once
    MIN_ESTABLISHED forward ACKs were seen and all its bits are available."""
    n = len(acked_seq)
    accepted, lost = np.zeros(n, dtype=bool), np.full(n, np.nan)
    prev, n_forward = None, 0
    for i in range(n):
        cur = int(acked_seq[i]) % C.SEQ_MOD
        if prev is None:
            prev = cur
            continue
        delta = (cur - prev) % C.SEQ_MOD
        if delta == 0 or delta > C.SEQ_MOD // 2:       # duplicate or older ACK: ignored
            continue
        words = history[i]
        n_bits = min(max(0, int(history_count[i])) * 32, len(words) * 32)
        missing = unknown = 0
        for k in range(delta):                          # packets cur, cur-1, ..., prev+1
            if k >= n_bits:
                unknown += 1
            elif not (words[k // 32] >> (k % 32)) & 1:
                missing += 1
        n_forward += 1
        if n_forward >= C.MIN_ESTABLISHED and unknown == 0:
            accepted[i], lost[i] = True, float(missing)
        prev = cur
    return accepted, lost


def flow_losses(flow):
    """{path: (accepted, lost)} for the flow's client-to-server packets."""
    return {"c2s": c2s_loss(flow.seq), "s2c": s2c_loss(flow.acked_seq, flow.history, flow.history_count)}


# ---------------------------------------------------------------------------
# LossDecay counter
# ---------------------------------------------------------------------------
def scan_flow(flow, losses, taus):
    """LossDecay counters of every half-life in `taus`, at the packets that reveal loss
    (the only packets where it can alert). Returns a dict of arrays (one row per such
    packet; per-half-life columns have shape (n, len(taus))):
      t, teff        arrival time; elapsed playing time (the counter decays over it)
      inc_c, inc_s   lost packets revealed by this packet, per direction
      guard          fixed guards hold (warm-up, idle gap, recent loss, end of flow)
      S_c, S_s       counter per direction, after this packet
      nonrec         time since the counter last decreased (-inf if it just did)
    """
    H, n = len(taus), len(flow.t)
    rows = dict(t=[], teff=[], inc_c=[], inc_s=[], guard=[], S_c=[], S_s=[], nonrec=[])
    if n:
        ln2 = math.log(2.0)
        t_all, playing = flow.t.tolist(), flow.playing.tolist()
        acc = {p: losses[p][0].tolist() for p in PATHS}
        lost = {p: losses[p][1].tolist() for p in PATHS}
        first_t, t_end = t_all[0], t_all[-1]
        last_t, teff = first_t, 0.0
        last_loss_t = {p: (None if playing[0] else first_t) for p in PATHS}
        S = {p: [0.0] * H for p in PATHS}
        rising_since = [None] * H
        recent, recent_sum = deque(), 0.0
        for i in range(1, n):
            t = t_all[i]
            if not playing[i]:                   # warm-up: the counter is frozen
                last_t = t
                last_loss_t = {p: t for p in PATHS}
                rising_since = [None] * H
                continue
            dt = max(0.0, t - last_t)
            teff += dt
            inc, lost_now = {}, 0.0
            for p in PATHS:
                inc[p] = max(0.0, float(lost[p][i])) if acc[p][i] else 0.0
                if acc[p][i]:
                    lost_now += inc[p]
            before = [S["c2s"][j] + S["s2c"][j] for j in range(H)]
            for p in PATHS:
                last = last_loss_t[p]
                d_since = max(0.0, t - (last if last is not None else t))
                for j, tau in enumerate(taus):
                    S[p][j] = S[p][j] * math.exp(-ln2 * d_since / tau) + inc[p]
                last_loss_t[p] = t
            after = [S["c2s"][j] + S["s2c"][j] for j in range(H)]
            for j in range(H):
                if after[j] > 0 and after[j] >= before[j]:
                    if rising_since[j] is None:
                        rising_since[j] = t
                else:
                    rising_since[j] = None
            recent.append((t, lost_now))
            recent_sum += lost_now
            while recent and recent[0][0] < t - C.LOSS_WINDOW:
                recent_sum -= recent.popleft()[1]
            if lost_now > 0:
                rows["t"].append(t)
                rows["teff"].append(teff)
                rows["inc_c"].append(inc["c2s"])
                rows["inc_s"].append(inc["s2c"])
                rows["guard"].append(dt <= C.IDLE_RESET and t - first_t >= C.T_WARM_MIN
                                     and t < t_end - C.END_GUARD and recent_sum >= C.MIN_LOST_IN_WINDOW)
                rows["S_c"].append(list(S["c2s"]))
                rows["S_s"].append(list(S["s2c"]))
                rows["nonrec"].append([t - s if s is not None else -math.inf for s in rising_since])
            last_t = t
    out = {k: np.asarray(rows[k], dtype=float) for k in ("t", "teff", "inc_c", "inc_s")}
    out["guard"] = np.asarray(rows["guard"], dtype=bool)
    for k in ("S_c", "S_s", "nonrec"):
        out[k] = np.asarray(rows[k], dtype=float).reshape(-1, H)
    return out


def adaptive_threshold(scan, j, tau, h_min, k, tau_base, freeze=True):
    """Adaptive threshold at every row of `scan` for several (h_min, k, tau_base) at once
    (arrays of shape (C,)); returns shape (n, C). See the module docstring."""
    h_min, k, tau_base = (np.asarray(x, dtype=float) for x in (h_min, k, tau_base))
    al, lam = math.log(2.0) / tau, math.log(2.0) / tau_base

    def gain(rate, d, el):
        # lam * integral_0^d exp(-lam (d - u)) exp(-rate u) du, and its limit rate -> lam
        with np.errstate(divide="ignore", invalid="ignore"):
            g = lam * (math.exp(-rate * d) - el) / (lam - rate)
        return np.where(np.abs(lam - rate) < 1e-9 * lam, lam * d * el, g)

    S = (scan["S_c"][:, j] + scan["S_s"][:, j]).tolist()
    te = scan["teff"].tolist()
    out = np.empty((len(S), len(h_min)))
    m, m2 = np.zeros(len(h_min)), np.zeros(len(h_min))
    frozen = np.zeros(len(h_min), dtype=bool)
    S0, t0 = 0.0, te[0] if te else 0.0
    for i in range(len(S)):
        d = te[i] - t0
        if d > 0:
            el = np.exp(-lam * d)
            if S0 > 0:
                nm, nm2 = m * el + S0 * gain(al, d, el), m2 * el + S0 * S0 * gain(2 * al, d, el)
            else:
                nm, nm2 = m * el, m2 * el
            m, m2 = np.where(frozen, m, nm), np.where(frozen, m2, nm2)
        out[i] = np.maximum(h_min, m + k * np.sqrt(np.maximum(m2 - m * m, 0.0)))
        if freeze:
            frozen = S[i] >= out[i]
        S0, t0 = S[i], te[i]
    return out


def s2c_share(scan, j):
    """Share of the counter that comes from server->client loss."""
    tot = scan["S_c"][:, j] + scan["S_s"][:, j]
    with np.errstate(divide="ignore", invalid="ignore"):
        return np.where(tot > 0, scan["S_s"][:, j] / tot, 0.0)


def lossdecay_fire(scan, j, threshold, safeguards=True):
    """Rows where LAGuard_DDoS alerts (threshold: one column of adaptive_threshold).
    safeguards=False: the behaviour model alone (no downlink guard, no persistence)."""
    fire = ((scan["S_c"][:, j] + scan["S_s"][:, j]) >= threshold) & scan["guard"]
    if safeguards:
        fire &= s2c_share(scan, j) >= C.MIN_S2C_SHARE
        fire &= scan["nonrec"][:, j] >= C.NONRECOVERY
    return fire


# ---------------------------------------------------------------------------
# Input of the DDoS baselines
# ---------------------------------------------------------------------------
def baseline_series(flow, losses):
    """Per scored packet (playing phase, first packet skipped): time, IAT, lost and
    expected packets (both directions), loss fraction, and the fixed guards."""
    t = flow.t
    lost, expected = np.zeros(len(t)), np.zeros(len(t))
    for p in PATHS:
        ok = np.asarray(losses[p][0], dtype=bool)
        L = np.where(ok, np.maximum(np.nan_to_num(losses[p][1]), 0.0), 0.0)
        lost += L
        expected += np.where(ok, L + 1.0, 0.0)
    idx = np.flatnonzero(flow.playing)
    idx = idx[idx > 0]
    dt = np.maximum(np.diff(t, prepend=t[0]), 0.0) if len(t) else np.zeros(0)
    x = np.where(expected > 0, lost / np.maximum(expected, 1e-12), 0.0)
    guard = (dt <= C.IDLE_RESET) & (t - (t[0] if len(t) else 0) >= C.T_WARM_MIN) & \
            (t < (t[-1] if len(t) else 0) - C.END_GUARD)
    return dict(t=t[idx], dt=dt[idx], lost=lost[idx], expected=expected[idx], x=x[idx], guard=guard[idx])
