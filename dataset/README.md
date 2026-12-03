# LAGuard dataset

Labelled network traces of matches played on an Unreal Engine 5.7 game server,
with lag-switch and DoS attacks performed during the matches. This is the data used
to evaluate LAGuard. `../artifact` reproduces every result of the paper from it:

```bash
cd ../artifact
pip install -r requirements.txt
python reproduce.py --data ../dataset --out results
```

## Content

| | |
|---|---|
| Captures (matches) | 47, in 6 sessions recorded on 5 days between 2026-02-20 and 2026-11-05 (sessions 3 and 4 ran in parallel) |
| Packets | 4,938,397 (2,745,770 client to server, 2,192,627 server to client) |
| Flows (one client connection in one match) | 365 |
| Player ids in the join log | 41 machines: 39 human (`P01`–`P39`) and 2 running bot clients (`BOT1`, `BOT2`). Ids identify machines, not people |
| Join events | 1,115 |
| Attack segments on the 351 evaluated flows | 272 lag switch, 117 DoS |

The packets were captured on the game server, so every packet is one the server
sent or received. Only the packet headers that the detectors use are released (see
below).

```
dataset/
  sessions/<capture>.csv.gz   one file per capture, named after its start time (UTC),
                              e.g. 2026-02-20_15-08-37.csv.gz
  player_ip_map.csv           the game's join log: which player joined from which address
  sessions.csv                which session and match each capture belongs to
```

`sessions.csv` has the columns `session` (1–6), `match` (1, 2, … within the session,
in recording order) and `capture` (the file name in `sessions/`, without `.csv.gz`).

## `sessions/<capture>.csv.gz`

One row per UDP packet seen by the server, in capture order.

| Column | Type | Content |
|---|---|---|
| `timestamp` | float | arrival or departure time at the server, seconds since 1970-01-01 UTC (µs resolution) |
| `src_ip` | string | source address (pseudonymised, see below) |
| `src_port` | int | source UDP port |
| `dst_ip` | string | destination address (pseudonymised) |
| `dst_port` | int | destination UDP port (the game server listens on `7777`) |
| `direction` | string | `incoming` (client to server) or `outgoing` (server to client) |
| `phase` | string | match phase: `warmup`, `playing` or `postgame` (empty for 204 packets). The detectors only use `playing` packets |
| `Seq` | int | Unreal Engine packet sequence number (14 bits, wraps at 16384) |
| `AckedSeq` | int | sequence number of the last packet the sender received from the other side |
| `HistoryWordCount` | int | number of 32-bit words in the acknowledgement history |
| `HistoryWords` | string | the history words, space-separated unsigned 32-bit integers. Bit *k* (least significant bit first) tells whether packet `AckedSeq - k` was received |
| `is_cheating` | bool | `True` if the client sent the packet while an attack was affecting its flow (see *Labels* below) |
| `cheat_type` | string | the active attack: `LagSwitch`, `DOS`, `DOS\|LagSwitch` or `LagSwitch\|DOS` (both at once), `FixedDelay`, or empty when `is_cheating` is `False` |

### Labels

The two attacks are labelled on different players' flows:

- **Lag switch (`LagSwitch`)**: the labels are on the packets of the **cheater's**
  flow, the player who uses the lag switch.
- **DoS (`DOS`)**: the labels are on the packets of the **victim's** flow, the
  player who is attacked.
- **Both (`DOS|LagSwitch`, `LagSwitch|DOS`)**: the flow was the cheater's flow of a
  lag switch and the victim's flow of a DoS at the same time. These packets count as
  attack packets for both tasks.
- `FixedDelay` marks a third manipulation that the paper does not evaluate; the
  artifact ignores it.

Only client-to-server packets (`direction` = `incoming`) carry labels; server-to-client
packets always have `is_cheating` = `False`. The ground-truth attack segments of a
flow are built from the times of its labelled packets.

A flow is identified by its pair of endpoints `(src_ip:src_port, dst_ip:dst_port)`,
in either direction.

## `player_ip_map.csv`

One row per time a player joined a match.

| Column | Type | Content |
|---|---|---|
| `timestamp` | string | join time, ISO 8601 in UTC, e.g. `2026-02-20 15:11:24.737000+00:00` |
| `ip_port` | string | address and UDP port the client joined from, e.g. `10.1.1.42:5129` (same pseudonyms as the packets) |
| `name_expanded` | string | player id |
| `base_name` | string | player id (identical to `name_expanded`, kept for compatibility with the artifact) |

A flow belongs to the player whose latest join from the flow's client `ip:port`
precedes the start of the flow. This attribution is used for the player-level
results.

## Pseudonymisation

The original traces were pseudonymised before release:

- **IP addresses.** Every address, including the server's, is replaced by a private
  address `10.1.x.y`. A real address always maps to the same pseudonym, in every
  capture and in the join log, so flows and players can still be followed across
  matches. The pseudonyms were assigned in a random order, and the mapping was not
  kept, so it cannot be inverted.
- **Player identities.** Every machine name is replaced by a player id: `P01`,
  `P02`, … in order of first join, and `BOT1`, `BOT2` for the two bot clients.
- **Removed data.** Packet payloads, geolocation (country, region, ISP), every other
  column, and the join events of matches outside the 47 captures are not released.
- **Kept data.** UDP ports and timestamps are kept, because the flows and the
  attribution of flows to players need them.

All the results of the paper are identical on the original and on the pseudonymised
data. `../artifact/tools/export_dataset.py` performs the pseudonymisation.
