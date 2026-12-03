"""Loading the labelled captures, ground truth, and the selection of evaluated flows.

A *session* is one capture (one match). A *flow* is one client's connection to the
server in a session, identified by its canonical (ip:port, ip:port) pair. Both
detectors only see the flow's client-to-server packets; the ground truth and the
flow's duration use the packets of both directions.
"""
from __future__ import annotations

import glob
import os
import pickle
import re
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from . import config as C

# columns every session table must provide
REQUIRED = ["timestamp", "src_ip", "src_port", "dst_ip", "dst_port", "direction", "phase",
            "Seq", "AckedSeq", "HistoryWordCount", "HistoryWords", "is_cheating", "cheat_type"]


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Flow:
    """One client's connection in one session."""
    session: str
    flow_id: str
    start: float                    # first packet, either direction (s)
    end: float                      # last packet, either direction (s)
    segments: dict                  # task -> [(start, end)] ground-truth attack segments
    # client-to-server packets, in arrival order
    t: np.ndarray                   # arrival time (s)
    seq: np.ndarray                 # packet sequence number
    acked_seq: np.ndarray           # last server packet acknowledged by the client
    history: list                   # ack history words (tuple of int per packet)
    history_count: np.ndarray       # number of valid history words
    playing: np.ndarray             # bool: the match is running (not warm-up)
    cheating: np.ndarray            # bool: packet sent during any labelled attack
    client: str = ""                # client ip:port (source of the incoming packets)

    @property
    def duration(self):
        return self.end - self.start

    def benign_hours(self, task):
        """Flow time outside its own attack segments, in hours."""
        attacked = sum(e - s for s, e in self.segments[task])
        return max(0.0, self.duration - attacked) / 3600


@dataclass
class Session:
    name: str
    flows: list = field(default_factory=list)

    @property
    def day(self):
        return self.name[:10]


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------
def session_name(key):
    """'2026-02-20_15-08-37' for a datetime key; the key itself otherwise."""
    if hasattr(key, "strftime"):
        return key.strftime("%Y-%m-%d_%H-%M-%S")
    return str(key)


def load_tables(data_dir):
    """{session name: packet table}, from sessions/*.csv.gz or sessions.pkl in data_dir."""
    files = sorted(glob.glob(os.path.join(data_dir, "sessions", "*.csv.gz")))
    if files:
        # round_trip: read back exactly the float timestamps that were written
        return {os.path.basename(f)[:-len(".csv.gz")]: pd.read_csv(f, float_precision="round_trip",
                                                                       dtype={"HistoryWords": str, "cheat_type": str})
                for f in files}
    pkl = os.path.join(data_dir, "sessions.pkl")
    if os.path.exists(pkl):
        with open(pkl, "rb") as fh:
            raw = pickle.load(fh)
        return {session_name(k): df for k, df in raw.items()}
    raise FileNotFoundError(f"no sessions/*.csv.gz nor sessions.pkl in {data_dir}")


def epoch_seconds(ts):
    """Timestamps as float seconds since 1970 (UTC); datetimes without a zone are UTC."""
    if pd.api.types.is_datetime64_any_dtype(ts):
        if ts.dt.tz is None:
            ts = ts.dt.tz_localize("UTC")
        return ((ts.dt.tz_convert("UTC") - pd.Timestamp(0, tz="UTC")) / pd.Timedelta(seconds=1)).to_numpy(float)
    return pd.to_numeric(ts).to_numpy(float)


def canonical_flow_id(src_ip, src_port, dst_ip, dst_port):
    """The same id for both directions of a connection."""
    a, b = (src_ip, src_port), (dst_ip, dst_port)
    if a <= b:
        return f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
    return f"{dst_ip}:{dst_port}-{src_ip}:{src_port}"


def _history_words(v):
    """Ack history words of one packet as a tuple of unsigned 32-bit ints."""
    if v is None or (isinstance(v, float) and np.isnan(v)):
        return ()
    if isinstance(v, str):
        parts = re.findall(r"-?\d+", v)
    elif np.isscalar(v):
        parts = [v]
    else:
        parts = list(v)
    return tuple(int(w) & 0xFFFFFFFF for w in parts)


def segments_from_times(times, task):
    """Attack segments from the times of attack packets: merge gaps <= TRUTH_MERGE_GAP,
    then extend each segment to the task's minimum duration (start unchanged)."""
    if len(times) == 0:
        return []
    t = np.sort(np.asarray(times, dtype=float))
    br = np.where(np.diff(t) > C.TRUTH_MERGE_GAP)[0]
    starts, ends = np.r_[t[0], t[br + 1]], np.r_[t[br], t[-1]]
    return [(s, max(e, s + C.MIN_SEGMENT[task])) for s, e in zip(starts.tolist(), ends.tolist())]


def build_session(name, df):
    """Packet table of one capture -> Session of Flow objects."""
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise KeyError(f"session {name}: missing columns {missing}")
    t_all = epoch_seconds(df["timestamp"])
    order = np.argsort(t_all, kind="stable")              # arrival order, ties keep file order
    df, t_all = df.iloc[order].reset_index(drop=True), t_all[order]

    keys = df[["src_ip", "src_port", "dst_ip", "dst_port"]].astype({"src_ip": str, "dst_ip": str})
    uniq = keys.drop_duplicates()
    ids = {tuple(r): canonical_flow_id(r[0], int(r[1]), r[2], int(r[3])) for r in uniq.itertuples(index=False)}
    fid = np.array([ids[tuple(r)] for r in keys.itertuples(index=False)], dtype=object)

    incoming = df["direction"].astype(str).str.lower().isin(["incoming", "in"]).to_numpy()
    cheating = df["is_cheating"].fillna(False).astype(bool).to_numpy()
    ctype = df["cheat_type"].astype(str).to_numpy()
    playing = (df["phase"].astype(str) == "playing").to_numpy()

    session = Session(name)
    for f in pd.unique(fid):
        rows = fid == f
        tf = t_all[rows]
        segments = {task: segments_from_times(tf[cheating[rows] & np.isin(ctype[rows], list(labels))], task)
                    for task, labels in C.LABELS.items()}
        inc = np.flatnonzero(rows & incoming)
        out = np.flatnonzero(rows & ~incoming)
        client = (f"{keys.src_ip.iat[inc[0]]}:{int(keys.src_port.iat[inc[0]])}" if len(inc) else
                  f"{keys.dst_ip.iat[out[0]]}:{int(keys.dst_port.iat[out[0]])}")
        session.flows.append(Flow(
            session=name, flow_id=f, start=float(tf.min()), end=float(tf.max()), segments=segments,
            t=t_all[inc], seq=df["Seq"].to_numpy()[inc].astype(np.int64),
            acked_seq=df["AckedSeq"].to_numpy()[inc].astype(np.int64),
            history=[_history_words(v) for v in df["HistoryWords"].to_numpy()[inc]],
            history_count=df["HistoryWordCount"].to_numpy()[inc].astype(np.int64),
            playing=playing[inc], cheating=cheating[inc], client=client))
    return session


def load_sessions(data_dir):
    """All captures of data_dir as Session objects, sorted by name."""
    tables = load_tables(data_dir)
    return [build_session(name, tables[name]) for name in sorted(tables)]


# ---------------------------------------------------------------------------
# Benign inter-arrival times and flow selection
# ---------------------------------------------------------------------------
def ue_accepted(seq):
    """Packets Unreal Engine accepts, in arrival order: only a sequence number newer
    than the last accepted one (14-bit wrap-around); late and duplicate packets are
    discarded by the receiver."""
    keep = np.zeros(len(seq), dtype=bool)
    last = None
    for i, s in enumerate(seq):
        if last is None or 0 < (int(s) - last) % C.SEQ_MOD < C.SEQ_MOD // 2:
            keep[i] = True
            last = int(s)
    return keep


def client_iat_stats(sessions):
    """Per flow: benign client-to-server inter-arrival times (IATs) of the packets UE
    accepts. An IAT is kept only if both its packets are outside any attack, so
    removing attack packets never creates an artificial gap. Flows with fewer than
    MIN_IATS such IATs are left out."""
    rows = []
    for s in sessions:
        for f in s.flows:
            acc = ue_accepted(f.seq)
            t, c = f.t[acc], f.cheating[acc]
            iat = np.diff(t)
            iat = iat[~c[:-1] & ~c[1:] & (iat > 0)]
            if len(iat) < C.MIN_IATS:
                continue
            rows.append(dict(session=s.name, flow=f.flow_id, n_iat=len(iat), median=np.median(iat),
                             p99=np.percentile(iat, 99), max=iat.max()))
    return pd.DataFrame(rows)


def select_flows(sessions, stats, max_median=C.MAX_MEDIAN_IAT):
    """Keep the flows whose median client IAT is below max_median (the evaluation set)."""
    keep = set(zip(stats.session[stats["median"] < max_median], stats.flow[stats["median"] < max_median]))
    out = []
    for s in sessions:
        flows = [f for f in s.flows if (s.name, f.flow_id) in keep]
        if flows:
            out.append(Session(s.name, flows))
    return out
