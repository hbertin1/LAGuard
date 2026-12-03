#!/usr/bin/env python3
"""Reproduce every table, figure and number of the LAGuard evaluation.

    python reproduce.py --data DATA_DIR [--out results] [--workers N] [--reuse]

DATA_DIR holds the labelled captures (sessions/*.csv.gz, or sessions.pkl) and the
join log player_ip_map.csv; see README.md. Outputs go to --out:

    figures/benign_iat_median.pdf     Fig. median benign client IAT (all flows)
    figures/benign_iat_worst.pdf      Fig. worst-case benign client IAT (evaluated flows)
    tables/detection.tex              Table I   (+ detection.csv)
    figures/budget.tex                Fig. detected segments within an FP budget (+ budget.csv)
    tables/confusion.tex              Table attribution of attack segments (+ confusion.csv)
    figures/halflives.tex             Fig. sensitivity to the half-lives (+ halflives.csv)
    tables/players.tex                Table player-level decisions (+ players.csv)
    numbers.md                        every number quoted in the text
    counts/                           TP/FP/FN of every configuration on every session

--reuse skips the detection runs when counts/ already exists (report only).
"""
import argparse
import pickle
import time
from pathlib import Path

import numpy as np

from laguard import config as C
from laguard import dataset, experiments, figures, players, report, scoring


def log(msg, t0=[time.perf_counter()]):
    print(f"[{time.perf_counter() - t0[0]:6.0f}s] {msg}", flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True, type=Path, help="dataset directory")
    ap.add_argument("--out", default=Path("results"), type=Path, help="output directory")
    ap.add_argument("--workers", type=int, default=None, help="parallel processes (default: CPUs - 1)")
    ap.add_argument("--reuse", action="store_true", help="reuse counts/ from a previous run")
    args = ap.parse_args()
    out_fig, out_tab, out_counts = (args.out / d for d in ("figures", "tables", "counts"))
    for d in (out_fig, out_tab, out_counts):
        d.mkdir(parents=True, exist_ok=True)

    # 1. Dataset: benign client IATs of every flow, and the evaluated flows -------------
    log(f"loading {args.data}")
    all_sessions = dataset.load_sessions(args.data)
    stats = dataset.client_iat_stats(all_sessions)
    stats.to_csv(args.out / "benign_iat_stats.csv", index=False)
    sessions = dataset.select_flows(all_sessions, stats)
    kept = stats[stats["median"] < C.MAX_MEDIAN_IAT]
    figures.benign_iat_median(stats, out_fig / "benign_iat_median.pdf")
    figures.benign_iat_worst(kept, out_fig / "benign_iat_worst.pdf")
    facts = {
        "captures (sessions)": len(all_sessions),
        "capture days": len({s.day for s in all_sessions}),
        "flows in the captures": sum(len(s.flows) for s in all_sessions),
        f"flows with >= {C.MIN_IATS} benign client IATs": len(stats),
        "... median IAT <= 20 ms": f"{100 * np.mean(stats['median'] <= 0.020):.0f}%",
        "... median IAT <= 50 ms": f"{100 * np.mean(stats['median'] <= 0.050):.0f}%",
        f"... excluded, median IAT >= {C.MAX_MEDIAN_IAT * 1e3:g} ms": len(stats) - len(kept),
        "evaluated flows": len(kept),
        "... P99 IAT <= 200 ms": f"{100 * np.mean(kept.p99 <= 0.2):.0f}%",
        "... P99 IAT <= 1 s": f"{100 * np.mean(kept.p99 <= 1.0):.0f}%",
        "... max IAT <= 1 s": f"{100 * np.mean(kept['max'] <= 1.0):.0f}%",
    }
    del all_sessions
    log(f"{len(sessions)} sessions, {len(kept)} evaluated flows")

    # 2. Run every configuration of every detector on every session ------------------
    cache = out_counts / "runs.pkl"
    if args.reuse and cache.exists():
        with open(cache, "rb") as fh:
            ls, ls_ref, dd, dd_ref = pickle.load(fh)
        log("reused counts/runs.pkl")
    else:
        ls, ls_ref = experiments.run(sessions, experiments.run_lagswitch_session, args.workers)
        log(f"lag switch: {ls.cfg.nunique()} configurations")
        dd, dd_ref = experiments.run(sessions, experiments.run_ddos_session, args.workers)
        log(f"DDoS: {dd.cfg.nunique()} configurations")
        with open(cache, "wb") as fh:
            pickle.dump((ls, ls_ref, dd, dd_ref), fh)
        for name, counts in (("lagswitch", ls), ("ddos", dd)):
            counts.drop(columns="delays").to_csv(out_counts / f"{name}.csv.gz", index=False)

    # 3. Tables and figures -------------------------------------------------------------
    hours = {t: experiments.benign_hours(sessions, t) for t in ("lagswitch", "ddos")}
    n_seg = {t: experiments.n_segments(sessions, t) for t in ("lagswitch", "ddos")}
    detection = report.detection_table(ls, dd, hours, n_seg, out_tab)
    report.budget_figure(ls, dd, hours, out_fig)
    curves = report.halflife_figure(ls, dd, out_fig)
    cm, both = scoring.attribution(sessions, ls_ref, dd_ref)
    report.confusion_table(cm, out_tab)

    # 4. Player-level decisions ---------------------------------------------------------
    join_log = players.load_join_log(args.data / "player_ip_map.csv")
    table, n_left_out = players.player_table(sessions, ls_ref, join_log)
    rules = players.evaluate_rules(table)
    report.players_table(rules, out_tab)

    # 5. Numbers quoted in the text -----------------------------------------------------
    ours_dd = scoring.best(scoring.totals(report.family(dd, "laguard"))).cfg
    delays = [x for lst in dd[dd.cfg == ours_dd].delays for x in lst]
    report.in_text_numbers(args.out / "numbers.md", facts, detection, ls, dd, hours, curves, cm, both,
                           table, rules, n_left_out, delays)
    log(f"done: {args.out.resolve()}")


if __name__ == "__main__":
    main()
