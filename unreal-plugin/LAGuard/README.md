# LAGuard: Unreal Engine plugin

Server-side detection of two network attacks in Unreal Engine games, from the headers
of the packets the clients send to the server:

- **LAGuard_LS**: lag switches (a player cuts and restores their own connection).
- **LAGuard_DDoS**: DoS attacks against a player; it flags the **victim**, not a cheater.

This is the implementation used in the paper. The detection logic
(`Source/LAGuard/Public/LAGuardCore.h`, `Private/LAGuardCore.cpp`) has no Unreal
dependency and gives exactly the same alerts as the evaluation artifact
(`../../artifact`); see [Checking against the artifact](#checking-against-the-artifact).

Written for Unreal Engine 5.7 (Win64 and Linux; dedicated or listen servers).

## Installation

1. Copy this `LAGuard` folder into your project's `Plugins/` folder, and enable it
   (Edit > Plugins, or `"Plugins": [{ "Name": "LAGuard", "Enabled": true }]` in the
   `.uproject`). Rebuild the project.
2. Add to the project's `Config/DefaultEngine.ini`:

   ```ini
   [/Script/OnlineSubsystemUtils.IpNetDriver]
   NetConnectionClassName="/Script/LAGuard.LAGuardNetConnection"

   [ConsoleVariables]
   ; per-packet OS receive timestamps (needed by LAGuard_LS)
   net.UseRecvMulti=1
   net.UseRecvTimestamps=1
   ```

   The first setting makes the engine use `ULAGuardNetConnection`, an `UIpConnection`
   that reads the header of every received packet before the engine processes it. If
   your game already uses its own connection class, derive it from
   `ULAGuardNetConnection` instead.

   The second gives each packet its arrival time from the operating system.
   `net.UseRecvMulti` is Linux only; on Windows use `net.IpNetDriverUseReceiveThread=1`.
   Without OS timestamps, packets are timed once per server frame and LAGuard_LS is
   unreliable; the plugin logs a warning in that case.

## Use

The detectors run in `ULAGuardSubsystem` (a game-instance subsystem), on the server
only, one instance per client connection. Nothing runs on clients.

```cpp
#include "LAGuardSubsystem.h"

ULAGuardSubsystem* LAGuard = GetGameInstance()->GetSubsystem<ULAGuardSubsystem>();

// A new lag-switch episode (alerts closer than EpisodeMergeGap form one episode)
LAGuard->OnLagSwitchEpisode.AddDynamic(this, &AMyGameMode::HandleLagSwitch);       // (APlayerController*, double Time, int32 EpisodeCount)

// The player's lag-switch score changed: 100 x (episodes in the last ActionWindowMinutes) / ActionEpisodes, capped at 100
LAGuard->OnLagSwitchScoreChanged.AddDynamic(this, &AMyGameMode::HandleScore);      // (APlayerController*, float Score)

// A player is the victim of a DoS attack
LAGuard->OnPlayerUnderAttack.AddDynamic(this, &AMyGameMode::HandleUnderAttack);    // (APlayerController*, double Time)

float Score = LAGuard->GetLagSwitchScore(PlayerController);
```

The same events and functions are available in Blueprints. What to do with them
(review, kick, compensate the victim) is up to the game. With the default settings,
the score reaches 67 at 2 episodes and 100 at 3 episodes within 30 minutes, the review
and action thresholds discussed in the paper.

Alert times are in seconds on the `FPlatformTime` clock.

## Settings

Project Settings > Plugins > LAGuard (saved in `DefaultGame.ini`, section
`[/Script/LAGuard.LAGuardSettings]`). The defaults are the paper's reference
configurations:

| setting | default | meaning |
|---|---|---|
| `bEnabled`, `bDetectLagSwitch`, `bDetectDDoS` | true | turn the detectors on or off |
| `LagSwitchTauGap` | 1.0 s | LAGuard_LS: half-life of the gap profile, tau_G |
| `LagSwitchTauBurst` | 0.003 s | LAGuard_LS: half-life of the burst profile, tau_B |
| `LagSwitchKGap` | 3.5 | LAGuard_LS: gap score threshold, k_G |
| `LagSwitchKBurst` | 1.75 | LAGuard_LS: burst depth threshold, k_B |
| `DDoSTau` | 5.0 s | LAGuard_DDoS: half-life of the loss counter, tau |
| `DDoSK` | 8.0 | LAGuard_DDoS: threshold = max(h_min, m + k sd) |
| `EpisodeMergeGap` | 2.0 s | alerts closer than this form one episode |
| `ActionEpisodes` | 3 | lag-switch episodes within the window for a score of 100 |
| `ActionWindowMinutes` | 30 | window over which episodes are counted |

The fixed safeguards of both detectors (minimum gap, warm-up, loss window, ...) are in
`FLSParams` and `FDDoSParams` in `LAGuardCore.h`.

## Checking against the artifact

`Tools/LAGuardReplay` replays the released captures through `LAGuardCore.cpp`, one
packet at a time as in the game, and compares its alerts with the artifact's:

```bash
cd Tools/LAGuardReplay
# Linux / macOS
g++ -O2 -std=c++17 -I../../Source/LAGuard/Public LAGuardReplay.cpp ../../Source/LAGuard/Private/LAGuardCore.cpp -o LAGuardReplay
# Windows, Developer Command Prompt for VS:
#   cl /O2 /EHsc /std:c++17 /I..\..\Source\LAGuard\Public LAGuardReplay.cpp ..\..\Source\LAGuard\Private\LAGuardCore.cpp

pip install -r ../../../../artifact/requirements.txt
python replay_check.py --artifact ../../../../artifact --data ../../../../dataset --exe ./LAGuardReplay
```

Expected output:

```
LS: 351 flows, artifact 202 alerts, C++ 202 alerts, 0 flows differ
DDoS: 351 flows, artifact 797 alerts, C++ 797 alerts, 0 flows differ
IDENTICAL
```

## Notes

- In the paper's evaluation, packets sent during the warm-up phase of a match are not
  scored. The plugin does not know the game's match phases and scores every packet.
- The detectors keep a few hundred bytes of state per connection and do a constant
  amount of work per packet; the paper reports no measurable CPU or memory overhead on
  the server.
