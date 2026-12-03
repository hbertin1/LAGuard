"""Checks that the in-game LAGuard detectors give the same alerts as the paper's artifact.

For every evaluated flow of the dataset, the artifact (artifact/laguard) runs
the reference configurations of LAGuard_LS and LAGuard_DDoS, and LAGuardReplay (the
C++ core of the game, LAGuardCore.cpp) replays the same packets one at a time.
The alert times must be identical.

    python replay_check.py --artifact ../../../../artifact --data ../../../../dataset --exe LAGuardReplay.exe
"""
import argparse
import os
import subprocess
import sys
import tempfile
from collections import defaultdict


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifact", required=True, help="artifact directory (the one containing laguard/)")
    ap.add_argument("--data", required=True, help="data directory (as for reproduce.py)")
    ap.add_argument("--exe", required=True, help="LAGuardReplay executable")
    ap.add_argument("--work", default=tempfile.gettempdir(), help="directory for the temporary files")
    a = ap.parse_args()

    sys.path.insert(0, os.path.abspath(a.artifact))
    from laguard import config as C, dataset, ddos, lagswitch

    sessions = dataset.load_sessions(a.data)
    sessions = dataset.select_flows(sessions, dataset.client_iat_stats(sessions))
    ref_ls, ref_dd = C.LS_REFERENCE, C.DD_REFERENCE

    expected = defaultdict(list)
    packets = os.path.join(a.work, "laguard_packets.txt")
    alerts = os.path.join(a.work, "laguard_alerts.txt")
    n_flows = 0
    with open(packets, "w") as out:
        for s in sessions:
            for f in s.flows:
                key = f"{s.name}/{f.flow_id}"
                n_flows += 1
                # artifact, reference configurations
                scan = lagswitch.scan_flow(f, [ref_ls["tau_G"]], [ref_ls["tau_B"]], ref_ls["k_G"])
                expected[key, "LS"] = lagswitch.gapburst_alerts(scan, 0, 0, ref_ls["k_G"], ref_ls["k_B"]).tolist()
                tau = ref_dd["tau"]
                scan = ddos.scan_flow(f, ddos.flow_losses(f), [tau])
                if len(scan["t"]):
                    thr = ddos.adaptive_threshold(scan, 0, tau, [C.h_min(tau)], [ref_dd["k"]], [C.TAU_BASE])[:, 0]
                    expected[key, "DDoS"] = scan["t"][ddos.lossdecay_fire(scan, 0, thr)].tolist()
                # packets for the C++ replay
                out.write(f"F {key}\n")
                for i in range(len(f.t)):
                    words = list(f.history[i])
                    n_words = min(max(0, int(f.history_count[i])), len(words))
                    assert n_words <= 8
                    words = (words + [0] * 8)[:8]
                    out.write(f"{float(f.t[i])!r} {int(f.seq[i])} {int(f.acked_seq[i])} {n_words} "
                              f"{' '.join(map(str, words))} {int(f.playing[i])}\n")

    subprocess.run([a.exe, packets, alerts], check=True)
    got = defaultdict(list)
    with open(alerts) as fh:
        for line in fh:
            key, det, t = line.rsplit(" ", 2)
            got[key, det].append(float(t))

    ok = True
    for det in ("LS", "DDoS"):
        keys = {k for k in set(expected) | set(got) if k[1] == det}
        n_exp = sum(len(expected[k]) for k in keys)
        n_got = sum(len(got[k]) for k in keys)
        bad = [k for k in keys if sorted(expected[k]) != sorted(got[k])]
        print(f"{det}: {n_flows} flows, artifact {n_exp} alerts, C++ {n_got} alerts, "
              f"{len(bad)} flows differ")
        for k in sorted(bad)[:5]:
            e, g = set(expected[k]), set(got[k])
            print(f"  {k[0]}: only artifact {sorted(e - g)[:5]}, only C++ {sorted(g - e)[:5]}")
        ok &= not bad
    print("IDENTICAL" if ok else "DIFFERENT")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
