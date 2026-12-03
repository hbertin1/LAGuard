"""From alerts to decisions about players (RQ4).

Each flow is attributed to the machine that joined the match from the flow's client
ip:port (the game's join log), so a player's alert episodes accumulate over all its
matches. Machine names that carry an instance suffix ("-<32 hex>[-<8 hex>]") are the
same machine as without it. A flow whose ip:port is not in the join log goes to the
machine that joined from the same IP on the same (UTC) day, if exactly one did; only
flows left unattributed become single-session pseudo-players.
A player is a cheater if it has lag-switch segments; cheaters with fewer than
MIN_CHEATS segments in total are left out (a rule needing N episodes cannot flag a
player who cheated fewer than N times); innocent players are always kept.
"""
from __future__ import annotations

import bisect
import math
import re

import pandas as pd

from . import config as C
from .scoring import episodes

_SUFFIX = re.compile(r"-[0-9A-F]{32}(-[0-9A-F]{8})?$")


def machine_name(name):
    """Machine name without the instance suffix some clients append."""
    return _SUFFIX.sub("", name.strip())


def load_join_log(path):
    """client ip:port -> sorted [(join time, machine name)]."""
    m = pd.read_csv(path, dtype=str, keep_default_na=False)
    m = m[m.ip_port.str.contains(":") & (m.name_expanded.str.strip() != "")].copy()
    ts = pd.to_datetime(m.timestamp, utc=True, errors="coerce", format="mixed")
    m["t"] = ((ts - pd.Timestamp("1970-01-01", tz="UTC")) / pd.Timedelta(seconds=1)).to_numpy(float)
    m["who"] = m.base_name.map(machine_name)
    m = m[m.who != ""].drop_duplicates(["ip_port", "t", "who"])
    log = {}
    for ip_port, t, who in zip(m.ip_port.str.strip(), m.t, m.who):
        if math.isfinite(t):
            log.setdefault(ip_port, []).append((t, who))
    for v in log.values():
        v.sort()
    return log


def attribute(events, t_start):
    """Machine of the latest join of this ip:port at or before the flow start (+ slack),
    else of the earliest join."""
    if not events:
        return None
    i = bisect.bisect_right([t for t, _ in events], t_start + C.JOIN_SLACK) - 1
    return events[i if i >= 0 else 0][1]


def attribute_by_ip(join_log, ip, t_start):
    """The machine that joined from this IP (any port) on the flow's UTC day, if only one did."""
    day = math.floor(t_start / 86400.0)
    who = {w for ip_port, events in join_log.items() if ip_port.rsplit(":", 1)[0] == ip
           for t, w in events if math.floor(t / 86400.0) == day}
    return next(iter(who)) if len(who) == 1 else None


def player_table(sessions, alerts, join_log):
    """One row per player: play hours, lag-switch segments, sorted episode starts."""
    rows = []
    for s in sessions:
        for f in s.flows:
            ipp = f.client
            who = (attribute(join_log.get(ipp, []), f.start)
                   or attribute_by_ip(join_log, ipp.rsplit(":", 1)[0], f.start))
            rows.append(dict(player=who or f"unmapped:{s.name}:{ipp}", mapped=who is not None,
                             start=f.start, end=f.end, segments=len(f.segments["lagswitch"]),
                             first_segment=min((a for a, _ in f.segments["lagswitch"]), default=math.nan),
                             starts=[e[0] for e in episodes(alerts.get((s.name, f.flow_id), []))]))
    flows = pd.DataFrame(rows)
    players = []
    for p, g in flows.groupby("player"):
        players.append(dict(player=p, mapped=bool(g.mapped.all()), flows=len(g),
                            play_hours=_union_hours(zip(g.start, g.end)), segments=int(g.segments.sum()),
                            first_segment=g.first_segment.min(),
                            starts=sorted(t for lst in g.starts for t in lst)))
    players = pd.DataFrame(players)
    players["cheater"] = players.segments > 0
    left_out = players.cheater & (players.segments < C.MIN_CHEATS)
    return players[~left_out].reset_index(drop=True), int(left_out.sum())


def _union_hours(intervals):
    tot, cur = 0.0, None
    for s, e in sorted(intervals):
        if cur is None or s > cur[1]:
            if cur is not None:
                tot += cur[1] - cur[0]
            cur = [s, e]
        else:
            cur[1] = max(cur[1], e)
    return (tot + (cur[1] - cur[0] if cur else 0.0)) / 3600


def flag_time(starts, rule, params):
    """Time at which a rule flags a player (None if never). starts: sorted episode starts.
    total N: at the N-th episode; window N, W: N episodes within W minutes."""
    if rule == "total":
        return starts[params[0] - 1] if len(starts) >= params[0] else None
    N, W = params
    for i in range(len(starts) - N + 1):
        if starts[i + N - 1] - starts[i] <= W * 60:
            return starts[i + N - 1]
    return None


def evaluate_rules(players):
    cheaters, innocents = players[players.cheater], players[~players.cheater]
    out = []
    for label, rule, params in C.PLAYER_RULES:
        tp = sum(flag_time(s, rule, params) is not None for s in cheaters.starts)
        fp = sum(flag_time(s, rule, params) is not None for s in innocents.starts)
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / len(cheaters)
        b2 = C.BETA ** 2
        out.append(dict(rule=label, cheaters_flagged=tp, cheaters=len(cheaters), innocents_flagged=fp,
                        innocents=len(innocents), precision=p, recall=r,
                        F=(1 + b2) * p * r / (b2 * p + r) if p + r else 0.0))
    return pd.DataFrame(out)
