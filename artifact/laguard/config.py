"""Every constant of the evaluation, in one place.

Values marked "fixed" are protocol facts or minimal safeguards that are never
tuned; values marked "grid" are the parameter grids searched by F0.5.
"""
import math

# ---------------------------------------------------------------------------
# Network / protocol (fixed)
# ---------------------------------------------------------------------------
SEQ_BITS = 14                      # Unreal Engine 5.7 packet sequence numbers are 14-bit
SEQ_MOD = 1 << SEQ_BITS

# ---------------------------------------------------------------------------
# Dataset selection (Section "Empirical analysis")
# ---------------------------------------------------------------------------
MIN_IATS = 50                      # flows with fewer clean client->server IATs are ignored
MAX_MEDIAN_IAT = 0.200             # s; slower clients (< 5 packets/s) are excluded

# ---------------------------------------------------------------------------
# Ground truth
# ---------------------------------------------------------------------------
LABELS = {
    "lagswitch": {"LagSwitch", "DOS|LagSwitch", "LagSwitch|DOS"},
    "ddos": {"DOS", "DOS|LagSwitch", "LagSwitch|DOS"},   # combined labels count for both tasks
}
TRUTH_MERGE_GAP = 5.0              # s; attack packets closer than this form one segment
MIN_SEGMENT = {"lagswitch": 5.0, "ddos": 10.0}   # s; shorter segments are extended to this

# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------
ALERT_MERGE_GAP = 2.0              # s; alerts of a flow closer than this form one episode
MATCH_TOL = 5.0                    # s; an episode may start up to this long after a segment ends
BETA = 0.5                         # F0.5: precision weighs twice as much as recall
FP_BUDGETS = [2, 5, 10, 15, 20, 25, 35, 50]

# ---------------------------------------------------------------------------
# Stream safeguards shared by both detectors (fixed)
# ---------------------------------------------------------------------------
EPS = 1e-6                         # log(dt + EPS)
IDLE_RESET = 20.0                  # s; a longer silence is not learned into the baseline
T_WARM_MIN = 5.0                   # s; no decision during the first seconds of a flow
END_GUARD = 1.0                    # s; no DDoS alert this close to the end of a flow
MIN_ESTABLISHED = 20               # packets before loss inference starts

# ---------------------------------------------------------------------------
# LAGuard_LS (lag switches): behaviour model = adaptive gap profile
# ---------------------------------------------------------------------------
T_GAP_MIN = 0.4                    # s; shorter gaps are never scored (fixed)
MIN_STD = 1.0                      # floor of the gap profile's std (log scale, fixed)
WARMUP_PACKETS = 10                # profile readiness (fixed)
N_EFF_MIN = 20.0                   # effective sample count for readiness (fixed)
TAU_MU = 0.5                       # s; half-life of the raw mean IAT (rate-aware readiness)

# knowledge module = burst confirmation after the gap (fixed design constants)
RATE_WINDOW = 2.0                  # s; sending rate estimated from Seq over this window
WINDOW_FACTOR = 1.5                # burst window = 1.5 x the packets expected during the gap
RECOVERY_PACKETS = 10              # packets after the window that must be back to normal
RECOVERY_K = 3.5                   # ... within RECOVERY_K standard deviations

LS_REFERENCE = dict(tau_G=1.0, tau_B=0.003, k_G=3.5, k_B=1.75)

# grid of LAGuard_LS (Table I, CV and the FP-budget figure)
LS_TAU_G = [1.0, 2.0, 5.0]
LS_TAU_B = [0.001, 0.002, 0.003, 0.005, 0.0075, 0.01]
LS_K_G = [3.0, 3.5, 4.0]
LS_K_B = [1.0, 1.25, 1.5, 1.75, 2.0]
# half-life sensitivity (Fig. "half-lives"): wider tau_G range, same tau_B
LS_SENS_TAU_G = [0.25, 0.5, 1.0, 2.0, 5.0, 10.0]

# behaviour model alone ("adaptive gap")
ADAPT_TAU_G = [0.25, 0.5, 1.0, 2.0, 5.0, 10.0]
ADAPT_K_G = [3.0, 3.5, 4.0, 4.5, 5.0, 5.5]

# ---------------------------------------------------------------------------
# LAGuard_DDoS (DoS victims): LossDecay counter + adaptive threshold
# ---------------------------------------------------------------------------
LOSS_WINDOW = 10.0                 # s
MIN_LOST_IN_WINDOW = 3             # lost packets in LOSS_WINDOW before any alert (fixed)
NONRECOVERY = 0.5                  # s; the counter must not have decreased for this long
MIN_S2C_SHARE = 0.05               # downlink guard: share of the counter from s2c loss
R_MIN = 5.0                        # lost packets/s; floor of the adaptive threshold (fixed)
TAU_BASE = 120.0                   # s; half-life of the counter's baseline (fixed)

DD_TAU = [0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0, 20.0, 30.0, 60.0, 90.0, 120.0]
DD_K = [1, 2, 3, 5, 8, 12, 16]
DD_REFERENCE = dict(tau=5.0, k=8.0)
DD_SENS_TAU_BASE = [30.0, 60.0, 120.0, 300.0, 600.0]


def h_min(tau, r_min=R_MIN):
    """Steady state of the counter under r_min lost packets per second."""
    return r_min * tau / math.log(2.0)


# ---------------------------------------------------------------------------
# Baselines
# ---------------------------------------------------------------------------
CALIB = 20                         # observations used to standardise CUSUM/EWMA inputs

# lag switch
PATENT_GAP = 0.4                   # s; fixed-gap rule of the patent
FIXED_GAP = [0.2, 0.3, 0.4, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 4.0, 5.0, 7.5, 10.0]
BURST_THETA = [0.0001, 0.00025, 0.0005, 0.00075, 0.001, 0.0015, 0.002, 0.003, 0.004,
               0.005, 0.0075, 0.01, 0.015, 0.02, 0.03, 0.05]
BURST_M = 2                        # packets after the gap that must arrive faster than theta
LS_CUSUM_K = [0.25, 0.5, 1, 2, 3, 5, 8, 12, 16, 20, 25, 30, 40]
LS_CUSUM_H = [0.25, 0.5, 1, 2, 5, 10, 20, 40, 80, 160, 320]
LS_PCUSUM_S = [0.5, 1, 2, 4, 8, 16, 32, 64, 128]
EWMA_TAU = [0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 30, 45, 60, 90, 120, 180]
EWMA_THR = [0.1, 0.25, 0.5, 0.75, 1, 1.5, 2, 3, 5, 8, 12, 20, 30, 50]

# DDoS
LOSS_STD_FLOOR = 0.05              # scale floor of the standardised loss fraction
RATE_WINDOWS = [0.5, 1.0, 2.0, 5.0, 10.0, 20.0]
RATE_THR = [0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.2, 0.25, 0.3, 0.4, 0.5, 0.6,
            0.75, 0.85, 0.9, 0.95]
DD_CUSUM_K = LS_CUSUM_K
DD_CUSUM_H = [0.25, 0.5, 1, 2, 5, 10, 20, 40, 80, 160, 320, 640, 1280]
DD_PCUSUM_S = [0.5, 1, 2, 4, 8, 16, 32]

# ---------------------------------------------------------------------------
# Player-level decisions (RQ4)
# ---------------------------------------------------------------------------
MIN_CHEATS = 3                     # cheaters with fewer lag switches in total are left out
JOIN_SLACK = 120.0                 # s; a join event may follow the flow start by this much
PLAYER_RULES = [                   # (label, rule, params)
    ("every alert", "total", (1,)),
    ("$\\ge 2$ episodes (review)", "total", (2,)),
    ("$\\ge 3$ episodes", "total", (3,)),
    ("$\\ge 3$ within 30\\,min (action)", "window", (3, 30)),
]
