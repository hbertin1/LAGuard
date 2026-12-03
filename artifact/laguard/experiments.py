"""Run every detector configuration on every session and count TP / FP / FN.

The result of each task is a table with one row per (configuration, session); all
tables and figures of the paper are computed from these tables (see report.py).
Sessions are processed in parallel; within a session, each detector reads the
packets once and every configuration of its grid is derived from that pass.
"""
from __future__ import annotations

import os
from concurrent.futures import ProcessPoolExecutor
import multiprocessing as mp

import numpy as np
import pandas as pd

from . import baselines as BL
from . import config as C
from . import ddos, lagswitch
from .scoring import score_session


def _fmt(v):
    return f"{v:g}"


# ---------------------------------------------------------------------------
# Configuration grids (the order within a family breaks ties in the selection)
# ---------------------------------------------------------------------------
def lagswitch_configs():
    out = [("fixed_gap", dict(G=g)) for g in C.FIXED_GAP]
    out += [("fixed_gap_burst", dict(G=C.PATENT_GAP, theta=th)) for th in C.BURST_THETA]
    out += [("cusum", dict(k=k, h=h)) for k in C.LS_CUSUM_K for h in C.LS_CUSUM_H]
    out += [("pcusum", dict(s=s, h=h)) for s in C.LS_PCUSUM_S for h in C.LS_CUSUM_H]
    out += [("ewma", dict(tau=tau, thr=thr)) for tau in C.EWMA_TAU for thr in C.EWMA_THR]
    out += [("adaptive_gap", dict(tau_G=tg, k_G=k)) for tg in C.ADAPT_TAU_G for k in C.ADAPT_K_G]
    out += [("laguard", dict(tau_G=tg, tau_B=tb, k_G=kg, k_B=kb))
            for tg in C.LS_SENS_TAU_G for tb in C.LS_TAU_B for kg in C.LS_K_G for kb in C.LS_K_B]
    return out


def ddos_configs():
    out = [("laguard", dict(tau=tau, k=k, tau_base=C.TAU_BASE)) for tau in C.DD_TAU for k in C.DD_K]
    out += [("laguard_tau_base", dict(tau=C.DD_REFERENCE["tau"], k=C.DD_REFERENCE["k"], tau_base=tb))
            for tb in C.DD_SENS_TAU_BASE]
    out += [("behaviour_only", dict(tau=tau, k=k, tau_base=C.TAU_BASE)) for tau in C.DD_TAU for k in C.DD_K]
    out += [("fixed_rate", dict(W=w, r=r)) for w in C.RATE_WINDOWS for r in C.RATE_THR]
    out += [("cusum", dict(k=k, h=h)) for k in C.DD_CUSUM_K for h in C.DD_CUSUM_H]
    out += [("pcusum", dict(s=s, h=h)) for s in C.DD_PCUSUM_S for h in C.DD_CUSUM_H]
    out += [("ewma", dict(tau=tau, thr=thr)) for tau in C.EWMA_TAU for thr in C.EWMA_THR]
    return out


def param_str(p):
    return " ".join(f"{k}={_fmt(v)}" for k, v in p.items())


# ---------------------------------------------------------------------------
# Lag switch: one session
# ---------------------------------------------------------------------------
def run_lagswitch_session(session):
    """Counts of every lag-switch configuration on one session, and the alerts of
    the reference LAGuard_LS configuration (for the attribution and player tables)."""
    k_min = min(C.LS_K_G)
    scans = {f.flow_id: lagswitch.scan_flow(f, C.LS_SENS_TAU_G, C.LS_TAU_B, k_min) for f in session.flows}
    z = {fid: BL.standardise_iat(s["obs_x"]) for fid, s in scans.items()}
    ewma_tau, ewma_stat = None, {}
    rows = []
    ref = None
    for i, (family, p) in enumerate(lagswitch_configs()):
        alerts = {}
        for fid, s in scans.items():
            t, dt = s["obs_t"], s["obs_dt"]
            if family == "fixed_gap":
                a = BL.fixed_gap(t, dt, p["G"])
            elif family == "fixed_gap_burst":
                a = BL.fixed_gap_burst(t, dt, p["G"], p["theta"])
            elif family == "adaptive_gap":
                a = lagswitch.adaptive_gap_alerts(s, C.LS_SENS_TAU_G.index(p["tau_G"]), p["k_G"])
            elif family == "laguard":
                a = lagswitch.gapburst_alerts(s, C.LS_SENS_TAU_G.index(p["tau_G"]),
                                              C.LS_TAU_B.index(p["tau_B"]), p["k_G"], p["k_B"])
            elif z[fid] is None:                       # too short for CUSUM / EWMA
                continue
            elif family == "ewma":
                if p["tau"] != ewma_tau:
                    ewma_tau, ewma_stat = p["tau"], {}
                if fid not in ewma_stat:
                    ewma_stat[fid] = BL.ewma(z[fid], dt[C.CALIB:], p["tau"])
                a = t[C.CALIB:][ewma_stat[fid] > p["thr"]]
            else:                                      # cusum / pcusum
                inc = z[fid] - p["k"] if family == "cusum" else p["s"] * z[fid] - 0.5 * p["s"] ** 2
                idx = BL.cusum_alarms(inc, p["h"])
                a = t[C.CALIB:][idx] if idx else np.empty(0)
            if len(a):
                alerts[fid] = a
        tp, fp, fn, delays = score_session(session, alerts, "lagswitch")
        rows.append(dict(cfg=i, family=family, params=param_str(p), **p, session=session.name,
                         day=session.day, TP=tp, FP=fp, FN=fn, delays=delays))
        if family == "laguard" and p == C.LS_REFERENCE:
            ref = {(session.name, fid): a for fid, a in alerts.items()}
    return rows, ref


# ---------------------------------------------------------------------------
# DDoS: one session
# ---------------------------------------------------------------------------
def run_ddos_session(session):
    """Counts of every DDoS configuration on one session, and the alerts of the
    reference LAGuard_DDoS configuration."""
    losses = {f.flow_id: ddos.flow_losses(f) for f in session.flows}
    scans = {f.flow_id: ddos.scan_flow(f, losses[f.flow_id], C.DD_TAU) for f in session.flows}
    configs = ddos_configs()

    # adaptive thresholds: one pass per (flow, tau) for all (k, tau_base) of that tau
    adaptive = [(n, p) for n, p in configs if n in ("laguard", "laguard_tau_base", "behaviour_only")]
    columns = {}
    for tau in C.DD_TAU:
        cols = list(dict.fromkeys((p["k"], p["tau_base"]) for _, p in adaptive if p["tau"] == tau))
        columns[tau] = {c: i for i, c in enumerate(cols)}
    thresholds = {}
    for fid, s in scans.items():
        if len(s["t"]):
            for j, tau in enumerate(C.DD_TAU):
                cols = list(columns[tau])
                thresholds[fid, tau] = ddos.adaptive_threshold(
                    s, j, tau, [C.h_min(tau)] * len(cols), [k for k, _ in cols], [tb for _, tb in cols])

    series = {f.flow_id: ddos.baseline_series(f, losses[f.flow_id]) for f in session.flows}
    z = {fid: BL.standardise_loss(o["x"]) for fid, o in series.items()}
    ewma_tau, ewma_stat = None, {}
    rows, ref = [], None
    for i, (family, p) in enumerate(configs):
        alerts = {}
        for fid in scans:
            if family in ("laguard", "laguard_tau_base", "behaviour_only"):
                s = scans[fid]
                if not len(s["t"]):
                    continue
                j = C.DD_TAU.index(p["tau"])
                thr = thresholds[fid, p["tau"]][:, columns[p["tau"]][p["k"], p["tau_base"]]]
                fire = ddos.lossdecay_fire(s, j, thr, safeguards=family != "behaviour_only")
                a = s["t"][fire]
            else:
                o = series[fid]
                if family == "fixed_rate":
                    fire = BL.fixed_loss_rate(o["t"], o["lost"], o["expected"], p["W"], p["r"])
                else:
                    if z[fid] is None:
                        continue
                    fire = np.zeros(len(o["t"]), dtype=bool)
                    if family == "ewma":
                        if p["tau"] != ewma_tau:
                            ewma_tau, ewma_stat = p["tau"], {}
                        if fid not in ewma_stat:
                            ewma_stat[fid] = BL.ewma(z[fid], o["dt"][C.CALIB:], p["tau"])
                        fire[C.CALIB:] = ewma_stat[fid] > p["thr"]
                    else:
                        inc = z[fid] - p["k"] if family == "cusum" else p["s"] * z[fid] - 0.5 * p["s"] ** 2
                        idx = BL.cusum_alarms(inc, p["h"])
                        if idx:
                            fire[C.CALIB + np.asarray(idx)] = True
                a = o["t"][fire & o["guard"]]
            if len(a):
                alerts[fid] = a
        tp, fp, fn, delays = score_session(session, alerts, "ddos")
        rows.append(dict(cfg=i, family=family, params=param_str(p), **p, session=session.name,
                         day=session.day, TP=tp, FP=fp, FN=fn, delays=delays))
        if family == "laguard" and p["tau"] == C.DD_REFERENCE["tau"] and p["k"] == C.DD_REFERENCE["k"]:
            ref = {(session.name, fid): a for fid, a in alerts.items()}
    return rows, ref


# ---------------------------------------------------------------------------
# All sessions
# ---------------------------------------------------------------------------
def run(sessions, worker, n_workers=None):
    """worker(session) for every session -> (counts table, reference alerts)."""
    n_workers = n_workers or max(1, (os.cpu_count() or 2) - 1)
    for var in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ.setdefault(var, "1")
    big_first = sorted(sessions, key=lambda s: -sum(len(f.t) for f in s.flows))   # balance the pool
    if n_workers == 1:
        parts = [worker(s) for s in big_first]
    else:
        with ProcessPoolExecutor(max_workers=n_workers, mp_context=mp.get_context("spawn")) as pool:
            parts = list(pool.map(worker, big_first))
    counts = pd.DataFrame([r for rows, _ in parts for r in rows])
    ref = {k: v for _, alerts in parts for k, v in (alerts or {}).items()}
    return counts, ref


def benign_hours(sessions, task):
    """Summed flow time outside the flows' own attack segments (benign player-hours)."""
    return sum(f.benign_hours(task) for s in sessions for f in s.flows)


def n_segments(sessions, task):
    return sum(len(f.segments[task]) for s in sessions for f in s.flows)
