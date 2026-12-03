"""Event-level scoring, matched per flow, and parameter selection.

Alerts of a flow closer than ALERT_MERGE_GAP form one *episode*. An episode matches a
ground-truth segment of the same flow if they overlap, with MATCH_TOL seconds of
tolerance after the segment ends. A segment with a matching episode is a TP, one
without is a FN, and an episode matching no segment of its flow is a FP (including
alerts on players who are not attacked).

Selection works on per-session counts (one row per configuration and session), so
in-sample, leave-one-day-out cross-validation (CV) and FP-budget results all come from the same table.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from . import config as C


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------
def episodes(times, gap=C.ALERT_MERGE_GAP):
    """Alert times -> [(start, end)] episodes; gaps <= gap are merged."""
    if len(times) == 0:
        return []
    t = np.sort(np.asarray(times, dtype=float))
    br = np.where(np.diff(t) > gap)[0]
    return list(zip(np.r_[t[0], t[br + 1]].tolist(), np.r_[t[br], t[-1]].tolist()))


def overlaps(episode, segment, tol=C.MATCH_TOL):
    return episode[0] <= segment[1] + tol and episode[1] >= segment[0]


def match_flow(eps, segments, tol=C.MATCH_TOL):
    """TP, FP, FN and detection delays (first matching episode start - segment start)."""
    tp = fn = 0
    matched, delays = set(), []
    for seg in segments:
        hits = [i for i, e in enumerate(eps) if overlaps(e, seg, tol)]
        if hits:
            tp += 1
            delays.append(max(0.0, min(eps[i][0] for i in hits) - seg[0]))
            matched.update(hits)
        else:
            fn += 1
    return tp, len(eps) - len(matched), fn, delays


def score_session(session, alerts, task):
    """alerts: {flow_id: alert times}. Returns TP, FP, FN, delays over the session."""
    tp = fp = fn = 0
    delays = []
    for f in session.flows:
        a, b, c, d = match_flow(episodes(alerts.get(f.flow_id, [])), f.segments[task])
        tp, fp, fn = tp + a, fp + b, fn + c
        delays += d
    return tp, fp, fn, delays


# ---------------------------------------------------------------------------
# Metrics and selection
# ---------------------------------------------------------------------------
def f_beta(tp, fp, fn, beta=C.BETA):
    b2 = beta * beta
    den = (1 + b2) * tp + b2 * fn + fp
    return (1 + b2) * tp / den if den else 0.0


def totals(counts, sessions=None):
    """Sum per configuration (optionally over a subset of sessions)."""
    c = counts if sessions is None else counts[counts.session.isin(sessions)]
    t = c.groupby("cfg", sort=True).agg(family=("family", "first"), params=("params", "first"),
                                         TP=("TP", "sum"), FP=("FP", "sum"), FN=("FN", "sum")).reset_index()
    t["F"] = [f_beta(*x) for x in t[["TP", "FP", "FN"]].to_numpy()]
    return t


def best(tot):
    """Best F0.5; ties: fewer FP, more TP, then the first configuration of the grid."""
    key = tot.assign(_F=tot.F.round(12))
    return key.sort_values(["_F", "FP", "TP", "cfg"], ascending=[False, True, False, True]).iloc[0]


def cv(counts):
    """Leave-one-day-out cross-validation: for each capture day, select on the other days and score the
    held-out day with that configuration. Returns (TP, FP, FN, F, [(day, params)])."""
    tp = fp = fn = 0
    picks = []
    for day in sorted(counts.day.unique()):
        train = counts[counts.day != day]
        sel = best(totals(train)).cfg
        test = counts[(counts.day == day) & (counts.cfg == sel)]
        tp, fp, fn = tp + test.TP.sum(), fp + test.FP.sum(), fn + test.FN.sum()
        picks.append((day, test.params.iloc[0]))
    return int(tp), int(fp), int(fn), f_beta(tp, fp, fn), picks


def budget_curve(counts, budgets=C.FP_BUDGETS):
    """Most TP of any configuration with at most B false positives (0 if no configuration
    stays within B: a detector can always meet a budget by not alerting)."""
    tot = totals(counts)
    return [(B, int(tot[tot.FP <= B].TP.max()) if (tot.FP <= B).any() else 0) for B in budgets]


def summary_row(counts, benign_hours):
    """In-sample best configuration and its CV estimate, as a dict."""
    b = best(totals(counts))
    l_tp, l_fp, l_fn, l_f, picks = cv(counts)
    return dict(params=b.params, TP=int(b.TP), FP=int(b.FP), FN=int(b.FN),
                P=b.TP / (b.TP + b.FP) if b.TP + b.FP else 0.0, R=b.TP / (b.TP + b.FN),
                F=b.F, FP_per_h=b.FP / benign_hours, cfg=int(b.cfg),
                CV_TP=l_tp, CV_FP=l_fp, CV_FN=l_fn, CV_F=l_f,
                CV_picks="; ".join(f"{d}: {p}" for d, p in picks))


# ---------------------------------------------------------------------------
# Attribution of attack segments when both detectors run (confusion table)
# ---------------------------------------------------------------------------
def attribution(sessions, alerts_ls, alerts_dd, tol=C.MATCH_TOL):
    """Rows = true attack class, columns = detector whose episode overlaps the segment.

    A segment counts for its own detector if that one fires (whatever the other does);
    for the other detector only if the other one alone fires and the segment does not
    also carry the other label (a combined label makes that alert correct)."""
    names = {"lagswitch": "LagSwitch", "ddos": "DDoS"}
    cm = {r: {"LagSwitch": 0, "DDoS": 0, "No alert": 0} for r in names.values()}
    both = {r: 0 for r in names.values()}
    for s in sessions:
        for f in s.flows:
            eps = {"lagswitch": episodes(alerts_ls.get((s.name, f.flow_id), [])),
                   "ddos": episodes(alerts_dd.get((s.name, f.flow_id), []))}
            for task, other in (("lagswitch", "ddos"), ("ddos", "lagswitch")):
                for seg in f.segments[task]:
                    own = any(overlaps(e, seg, tol) for e in eps[task])
                    oth = any(overlaps(e, seg, tol) for e in eps[other])
                    also_other = any(seg[0] <= o[1] and o[0] <= seg[1] for o in f.segments[other])
                    if own:
                        cm[names[task]][names[task]] += 1
                        both[names[task]] += oth
                    elif oth and not also_other:
                        cm[names[task]][names[other]] += 1
                    else:
                        cm[names[task]]["No alert"] += 1
    return pd.DataFrame(cm).T, both
