# LAGuard: server-side detection of network manipulation in online games

Companion repository of the paper *Lag or Cheat? Server-Side Detection of Network
Manipulation in Online Games*.

**LAGuard** (Loss-And-Gap guard) detects two network attacks at the game server, using
only the headers of the packets the server already receives:

- **LAGuard_LS** detects **lag switches (LS)**: a cheater holds back their own
  outgoing packets and releases them in a burst.
- **LAGuard_DDoS** detects **player-targeted DDoS attacks**: an attacker floods one
  player's connection. The alert identifies the **victim**, not a cheater.

Each detector learns every player's usual traffic (behaviour-based), and raises an
alert only when a deviation matches the attack's pattern (knowledge-based): a gap
followed by a burst and a recovery for LS, sustained loss in both directions for DDoS.

## Contents

| Folder | Content |
|---|---|
| [`dataset/`](dataset/README.md) | The labelled, pseudonymised network traces: 47 matches, 4.9 M packets, 281 LS and 120 DDoS attacks, recorded with volunteers in 7 countries |
| [`artifact/`](artifact/README.md) | Python code that reproduces every table, figure and number of the paper's evaluation from the dataset |
| [`unreal-plugin/LAGuard/`](unreal-plugin/LAGuard/README.md) | The detectors as an Unreal Engine 5.7 server-side plugin, with a tool that checks that it gives the same alerts as the artifact |

## Reproducing the paper's results

Requirements: Python 3 (tested with 3.13), and the packages in
`artifact/requirements.txt` (numpy, pandas, matplotlib).

```bash
cd artifact
pip install -r requirements.txt
python reproduce.py --data ../dataset --out results
```

This runs every detector and baseline over its parameter grid, on all captures, and
writes to `artifact/results/`:

| Paper | Output |
|---|---|
| Table: detection results, tuned and cross-validated (CV) | `tables/detection.tex`, `.csv` |
| Figure: detected attacks within a false-positive budget | `figures/budget.tex`, `.csv` |
| Table: attack attribution (LS vs DDoS alerts) | `tables/confusion.tex`, `.csv` |
| Figure: sensitivity to the half-lives | `figures/halflives.tex`, `.csv` |
| Table: player-level decisions | `tables/players.tex`, `.csv` |
| Figures: benign inter-arrival times | `figures/benign_iat_median.pdf`, `figures/benign_iat_worst.pdf` |
| Every number quoted in the text | `numbers.md` |

It takes one to two minutes on a 16-core machine, and uses all cores but one by
default (`--workers N` to change). `--reuse` regenerates the tables and figures from a
previous run without re-running the detectors. The `.tex` outputs are complete
`table`/`figure` environments. [`artifact/README.md`](artifact/README.md) explains
how the evaluation works and where each step is implemented.

## Dataset

Volunteers played *Kairos*, a multiplayer shooter built on Unreal Engine, over the
Internet, in six sessions, and triggered LS and DDoS attacks through in-game
abilities; DDoS attacks were emulated by dropping the victim's packets. The server
recorded every packet it sent and received, and logged the start and stop of each
attack.

Each file of `dataset/sessions/` is one match, one row per packet: timestamp, UDP
endpoints, direction, match phase, the Unreal Engine sequence number and
acknowledgements, and the attack label. LS labels are on the cheater's flow, DDoS
labels on the victim's. `dataset/player_ip_map.csv` maps the clients' addresses to
player ids, for the player-level results.

The data is pseudonymised: IP addresses are replaced by consistent random private
addresses, machine names by player ids (`P01`–`P39`, and `BOT1`, `BOT2` for the bot
clients), and payloads and geolocation are removed. All results are identical on the
original and the pseudonymised data. See [`dataset/README.md`](dataset/README.md) for
the column definitions and the labelling.

## Unreal Engine plugin

`unreal-plugin/LAGuard/` runs both detectors on a live Unreal Engine server, one
instance per client connection, and exposes their alerts and a per-player lag-switch
score to C++ and Blueprints. Its detection core has no engine dependency, and
`Tools/LAGuardReplay` replays the dataset through it to check that its alerts are
identical to the artifact's. See
[`unreal-plugin/LAGuard/README.md`](unreal-plugin/LAGuard/README.md) for installation
and settings.
