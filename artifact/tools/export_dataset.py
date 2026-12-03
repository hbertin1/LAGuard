#!/usr/bin/env python3
"""Export the labelled captures to the artifact's data format, pseudonymised.

    python tools/export_dataset.py PICKLE JOIN_LOG_CSV OUT_DIR [BOT_PREFIX]

PICKLE is the {capture: packet table} dictionary built by the analysis notebook;
JOIN_LOG_CSV the game's join log (player_ip_map.csv); BOT_PREFIX, optional, the
start of the machine names of the bot clients. Writes

    OUT_DIR/sessions/<capture>.csv.gz   only the columns the artifact reads
    OUT_DIR/player_ip_map.csv           join events: timestamp, ip_port, name_expanded, base_name

Pseudonymisation:
  * every IP address becomes a private address (10.x.y.z), the same one in every
    capture and in the join log. Addresses are numbered in a random order that is not
    stored, so the mapping cannot be inverted;
  * every machine name becomes a player id (P01, P02, ... in order of first join;
    the bot clients become BOT1, BOT2, ...);
  * packet payloads, geolocation and every other column are dropped, and so are
    the join events of matches that are not among the captures.
Ports and timestamps are kept: the flows and the attribution of flows to players
need them. The artifact's results are identical on the pseudonymised data.
"""
import os
import pickle
import random
import sys

import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from laguard.dataset import REQUIRED, epoch_seconds, session_name  # noqa: E402
from laguard.players import machine_name  # noqa: E402



def ip_map(tables, join_log):
    ips = set()
    for df in tables.values():
        ips.update(df["src_ip"].astype(str).unique())
        ips.update(df["dst_ip"].astype(str).unique())
    ips.update(ip_port.rsplit(":", 1)[0] for ip_port in join_log.ip_port)
    ips = sorted(ips)
    random.SystemRandom().shuffle(ips)   # unseeded: the order is not reproducible
    return {ip: f"10.{1 + i // 65025}.{1 + i // 255 % 255}.{1 + i % 255}" for i, ip in enumerate(ips)}


def name_map(join_log, bot_prefix=None):
    first = join_log.assign(who=join_log.base_name.map(machine_name)).sort_values("t").drop_duplicates("who")
    out, n_player, n_bot = {}, 0, 0
    for who in first.who:
        if bot_prefix and who.lower().startswith(bot_prefix.lower()):
            n_bot += 1
            out[who] = f"BOT{n_bot}"
        else:
            n_player += 1
            out[who] = f"P{n_player:02d}"
    return out


def main(pickle_path, join_log_path, out_dir, bot_prefix=None):
    os.makedirs(os.path.join(out_dir, "sessions"), exist_ok=True)
    with open(pickle_path, "rb") as fh:
        tables = pickle.load(fh)

    log = pd.read_csv(join_log_path, dtype=str, keep_default_na=False)
    log = log[log.ip_port.str.contains(":") & (log.name_expanded.str.strip() != "")
              & (log.base_name.map(machine_name) != "")].copy()
    log["ip_port"] = log.ip_port.str.strip()
    log["t"] = pd.to_datetime(log.timestamp, utc=True, errors="coerce", format="mixed")
    # only the join events of the released captures (the log also covers other matches)
    captured = {session_name(pd.Timestamp(k)) for k in tables}
    log = log[log.t.notna() & log.session.map(lambda s: session_name(pd.Timestamp(s))).isin(captured)]

    ips, names = ip_map(tables, log), name_map(log, bot_prefix)

    for key, df in tables.items():
        out = df[REQUIRED].copy()
        out["timestamp"] = epoch_seconds(df["timestamp"])
        out["src_ip"] = out.src_ip.astype(str).map(ips)
        out["dst_ip"] = out.dst_ip.astype(str).map(ips)
        out["HistoryWords"] = [" ".join(str(int(w) & 0xFFFFFFFF) for w in ws) for ws in df["HistoryWords"]]
        path = os.path.join(out_dir, "sessions", f"{session_name(key)}.csv.gz")
        out.to_csv(path, index=False)
        print(f"{path}: {len(out)} packets")

    ip, port = log.ip_port.str.rsplit(":", n=1).str[0], log.ip_port.str.rsplit(":", n=1).str[1]
    who = log.base_name.map(machine_name).map(names)
    pd.DataFrame({"timestamp": log.t.dt.strftime("%Y-%m-%d %H:%M:%S.%f+00:00"),
                  "ip_port": ip.map(ips) + ":" + port,
                  "name_expanded": who, "base_name": who}
                 ).sort_values("timestamp").to_csv(os.path.join(out_dir, "player_ip_map.csv"), index=False)
    print(f"{len(ips)} IP addresses, {len(names)} machines "
          f"({sum(v.startswith('BOT') for v in names.values())} bots), {len(log)} join events")


if __name__ == "__main__":
    if len(sys.argv) not in (4, 5):
        sys.exit(__doc__)
    main(*sys.argv[1:])
