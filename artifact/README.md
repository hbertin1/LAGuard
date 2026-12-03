# LAGuard: evaluation artifact

This repository reproduces every table, figure and number of the evaluation of
**LAGuard** (Loss-And-Gap guard), the server-side detectors of lag switches
(`LAGuard_LS`) and of DoS attacks against players (`LAGuard_DDoS`) in Unreal Engine
games, from the labelled packet captures.

One command regenerates everything in one to two minutes on a 16-core machine:

```bash
pip install -r requirements.txt
python reproduce.py --data ../dataset --out results
```

Tested with Python 3.13, numpy 2.5, pandas 3.0 and matplotlib 3.11.

## Data

`--data` is a directory containing (the released data is in `../dataset`, described in
`../dataset/README.md`):

```
data/
  sessions/<capture>.csv.gz   one file per capture (match), named after its start time
  player_ip_map.csv           the game's join log (which machine joined from which ip:port)
```

Each `sessions/*.csv.gz` row is one UDP packet seen by the game server:

| column | meaning |
|---|---|
| `timestamp` | arrival time at the server, seconds since 1970 (UTC) |
| `src_ip`, `src_port`, `dst_ip`, `dst_port` | UDP endpoints (pseudonymised addresses, real ports) |
| `direction` | `incoming` (client to server) or `outgoing` |
| `phase` | `playing` during the match, otherwise warm-up (ignored by the detectors) |
| `Seq` | packet sequence number (14 bits) |
| `AckedSeq`, `HistoryWordCount`, `HistoryWords` | the sender's acknowledgement: last packet received, and the bit field of the packets before it (space-separated 32-bit words) |
| `is_cheating`, `cheat_type` | ground truth: the packet was sent during an attack of this type (`LagSwitch`, `DOS`, or both) |

`player_ip_map.csv` has one row per join event, with columns `timestamp`,
`ip_port`, `name_expanded` and `base_name` (the machine name, used as the player
identity).

The released data is pseudonymised. Every IP address is replaced by a private
address (`10.x.y.z`), the same one in every capture and in the join log. The
numbering is random and was not kept, so it cannot be inverted. Every machine name is
replaced by a player id (`P01`, `P02`, … in order of first join; `BOT1` and `BOT2` are
the two bot clients). Packet payloads and geolocation are not released. Ports and
timestamps are kept, because flows and the attribution of flows to players need them.
The results are identical on the original and the pseudonymised data.

`tools/export_dataset.py` writes this layout, pseudonymised, from the
`{capture: DataFrame}` pickle built by the analysis notebook. `reproduce.py` also accepts that pickle
directly as `data/sessions.pkl`, with identical results.

## Outputs

| Paper | Output file | Computed in |
|---|---|---|
| Fig. median benign client IAT (all flows) | `figures/benign_iat_median.pdf` | `dataset.client_iat_stats`, `figures.py` |
| Fig. worst-case benign client IAT (evaluated flows) | `figures/benign_iat_worst.pdf` | same |
| Flow selection (359 flows, 351 evaluated) | `benign_iat_stats.csv`, `numbers.md` | `dataset.select_flows` |
| Table I, detection results and CV | `tables/detection.tex`, `.csv` | `experiments.py`, `scoring.summary_row` |
| Fig. detected segments within an FP budget | `figures/budget.tex`, `.csv` | `scoring.budget_curve` |
| Table, attribution of attack segments | `tables/confusion.tex`, `.csv` | `scoring.attribution` |
| Fig. sensitivity to the half-lives | `figures/halflives.tex`, `.csv` | `report.halflife_figure` |
| Table, player-level decisions | `tables/players.tex`, `.csv` | `players.py` |
| Numbers quoted in the text | `numbers.md` | `report.in_text_numbers` |
| TP/FP/FN of every configuration on every capture | `counts/lagswitch.csv.gz`, `counts/ddos.csv.gz` | `experiments.py` |

The `.tex` files are complete `table`/`figure` environments (pgfplots for the
figures) that can be `\input` in the paper. They use the paper's macros
`\ours`, `\oursdd`, `\tgap`, `\tburst`, `\tloss`, `\tbase`, `\kgap`, `\kburst`, `\kloss`.

`--reuse` regenerates the tables and figures from `counts/runs.pkl` without
re-running the detectors.

## How the evaluation works

1. **Flows.** A flow is one client's connection in one capture. The detectors only
   read its client-to-server packets. Flows whose clients send fewer than five
   packets per second (median benign IAT ≥ 200 ms) are excluded (`dataset.py`).
2. **Ground truth.** Within a flow, attack packets less than 5 s apart form a
   segment; segments are extended to at least 5 s (lag switch) or 10 s (DoS).
3. **Detectors.**
   - `lagswitch.py`: `LAGuard_LS` (adaptive gap profile plus burst confirmation)
     and the behaviour model alone.
   - `ddos.py`: `LAGuard_DDoS` (LossDecay counter with an adaptive threshold,
     downlink guard and persistence) and the behaviour model alone.
   - `baselines.py`: fixed gap (patent rule), fixed gap plus burst, fixed loss
     rate, CUSUM, probabilistic CUSUM and EWMA.

   Each detector reads a flow once and derives every configuration of its grid from
   that pass, so the whole grid costs about one run.
4. **Scoring** (`scoring.py`). Alerts less than 2 s apart form an episode. An
   episode matches a segment *of the same flow* if they overlap, with 5 s of
   tolerance after the segment ends. FP/h divides false positives by benign
   player-hours.
5. **Selection** (`scoring.py`). Every detector is tuned by F0.5 over its own grid
   (all grids are in `config.py`). Ties go to fewer FP, then more TP, then the
   first grid entry. CV selects on four capture days and scores the fifth.
6. **Players** (`players.py`). Flows are attributed to machines through the join
   log, and episodes are accumulated over all of a machine's matches.

All constants (safeguards, grids, tolerances) are in `laguard/config.py`.

## Verification

The detectors were re-implemented from the research code that produced the paper,
with the same arithmetic. On the paper's data, every TP/FP/FN count matches the
original scripts for every configuration and every capture: 36,331 lag-switch
counts, the 25,380 counts of the half-life grid, and all 751 DDoS configurations.
All tables, figures and in-text numbers are identical to the paper's, with one
convention made consistent. In the budget figure, a detector with no configuration
within a budget is plotted at 0 detected segments (it can always stay silent); the
original lag-switch script left those points out.
