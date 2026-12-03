// LAGuardCore.h
//
// LAGuard (Loss-And-Gap guard): online, per-connection versions of the two
// detectors evaluated in the paper, for ONE configuration each:
//
//   FLAGuardLS    lag switches   (artifact: laguard/lagswitch.py)
//   FLAGuardDDoS  DoS victims    (artifact: laguard/ddos.py)
//
// Both read only the client-to-server packets of one connection, in arrival
// order. This file has no Unreal dependency, so the same code is compiled in the
// game and in the standalone test that replays the paper's captures
// (Tools/LAGuardReplay) and compares the alerts with the Python artifact.
#pragma once

#include <cstdint>
#include <deque>
#include <vector>

namespace LAGuard
{
	// Unreal Engine packet sequence numbers are 14-bit (FNetPacketNotify::SequenceNumberBits)
	constexpr int SeqMod = 1 << 14;

	// Max ack-history words in a packet header (FNetPacketNotify::MaxSequenceHistoryLength / 32)
	constexpr int MaxHistoryWords = 8;

	/** What the detectors need from one client-to-server packet. */
	struct FPacket
	{
		double Time = 0.0;                    // arrival time at the server (s)
		int Seq = 0;                          // packet sequence number
		int AckedSeq = 0;                     // last server packet acknowledged by the client
		int HistoryWords = 0;                 // number of valid words in History
		uint32_t History[MaxHistoryWords] = {}; // bit k (LSB first) = server packet AckedSeq - k was received
		bool bPlaying = true;                 // match running (warm-up packets are not scored)
	};

	// ---------------------------------------------------------------------
	// LAGuard_LS
	// ---------------------------------------------------------------------

	/** Defaults: the paper's reference configuration and fixed safeguards (artifact: config.py). */
	struct FLSParams
	{
		// tuned (reference configuration)
		double TauGap = 1.0;          // tau_G, half-life of the gap profile (s)
		double TauBurst = 0.003;      // tau_B, half-life of the burst profile (s)
		double KGap = 3.5;            // k_G, gap score threshold
		double KBurst = 1.75;         // k_B, burst depth threshold

		// fixed safeguards
		double Eps = 1e-6;            // x = log(dt + Eps)
		double GapMin = 0.4;          // T_gap_min: shorter IATs are never gaps (s)
		double MinStd = 1.0;          // floor of the profile's std (log scale)
		int WarmupPackets = 10;       // profile readiness
		double NEffMin = 20.0;        // effective samples for readiness
		double TauMeanIAT = 0.5;      // half-life of the raw mean IAT (rate-aware readiness)
		double WarmTime = 5.0;        // no decision during the first seconds of a flow (s)
		double IdleReset = 20.0;      // longer silences are scored but not learned (s)

		// burst confirmation
		double RateWindow = 2.0;      // sending rate estimated from Seq over this window (s)
		double WindowFactor = 1.5;    // burst window = WindowFactor x packets expected during the gap
		int RecoveryPackets = 10;     // packets after the window that must be back to normal
		double RecoveryK = 3.5;       // ... within RecoveryK standard deviations
	};

	/**
	 * Lag-switch detector for one connection.
	 *
	 * Behaviour model: a time-aware EWMA profile (half-life TauGap) of the log-IAT
	 * x = log(dt + eps). A gap (dt >= GapMin) is scored before the profile learns it,
	 * z = (x - m) / max(sd, MinStd), and is a candidate when z > KGap.
	 *
	 * Knowledge module: the packets held during the gap are released in a burst.
	 * N = rate x gap packets are expected (rate from Seq over RateWindow s before the
	 * gap); the burst window holds the packets within WindowFactor x N sequence numbers
	 * of the last packet before the gap, and the RecoveryPackets packets after it must
	 * be back to normal. The candidate is confirmed when the burst depth
	 * (m - min m_B over the window) / sd exceeds KBurst, where m_B is a fast EWMA
	 * (half-life TauBurst) of the log-IAT of non-gap packets.
	 */
	class FLAGuardLS
	{
	public:
		explicit FLAGuardLS(const FLSParams& InParams = FLSParams());

		/** Feeds the next packet; appends to OutAlerts the time of every gap confirmed by it. */
		void OnPacket(const FPacket& Packet, std::vector<double>& OutAlerts);

	private:
		struct FCandidate
		{
			double Time;              // time of the gap (the alert time)
			double Z;                 // gap score
			double M, Sd;             // gap profile before the gap
			int Seq0;                 // last sequence number before the gap
			int Window;               // sequence offsets inside the burst window
			int Limit;                // the window must close within this many packets
			int Seen = 0;
			int After = -1;           // packets after the window back to normal (-1: still in the window)
			double MinBurst;          // min m_B over the window
		};

		bool ProfileReady(double T) const;
		double RequiredSamples() const;

		FLSParams P;
		bool bStarted = false;
		double FirstTime = 0.0, LastTime = 0.0;
		int SeqCur = 0;

		// gap profile
		bool bHasMean = false;
		double M = 0.0, V = 0.0, NEff = 0.0;
		long long N = 0;
		bool bHasMeanIAT = false;
		double MeanIAT = 0.0;

		// burst profile
		bool bHasBurst = false;
		double MBurst = 0.0;

		std::vector<FCandidate> Pending;
		std::deque<std::pair<double, int>> RecentSeq; // (time, seq) of recent packets, for the sending rate
	};

	// ---------------------------------------------------------------------
	// LAGuard_DDoS
	// ---------------------------------------------------------------------

	struct FDDoSParams
	{
		// tuned (reference configuration)
		double Tau = 5.0;             // half-life of the LossDecay counter (s)
		double K = 8.0;               // threshold = max(h_min, m + K sd)

		// fixed
		double RMin = 5.0;            // h_min = RMin tau / ln 2 (lost packets/s)
		double TauBase = 120.0;       // half-life of the counter's baseline (s)
		int MinEstablished = 20;      // packets before loss inference starts
		double LossWindow = 10.0;     // s
		int MinLostInWindow = 3;      // lost packets in LossWindow before any alert
		double NonRecovery = 0.5;     // the counter must not have decreased for this long (s)
		double MinS2CShare = 0.05;    // share of the counter from server->client loss
		double WarmTime = 5.0;        // no alert during the first seconds of a flow (s)
		double IdleReset = 20.0;      // no alert on the packet ending a longer silence (s)
		double EndGuard = 1.0;        // an alert is kept only if the flow lasts EndGuard s more
	};

	/**
	 * DoS-victim detector for one connection.
	 *
	 * Loss inference: client->server loss from gaps in the client's Seq, and
	 * server->client loss from the client's acknowledgements (AckedSeq + history).
	 * Behaviour model: S <- 2^(-dt/Tau) S + lost packets, over playing time, against
	 * the adaptive threshold h = max(h_min, m_S + K sd_S), where m_S and sd_S are a
	 * continuous-time EWMA (half-life TauBase) of S, frozen while S >= h.
	 * Knowledge module: >= MinS2CShare of S comes from server->client loss, and S has
	 * not decreased for NonRecovery seconds.
	 *
	 * An alert at time t is reported when a later packet arrives after t + EndGuard
	 * (the offline evaluation drops alerts within EndGuard of the flow's end).
	 */
	class FLAGuardDDoS
	{
	public:
		explicit FLAGuardDDoS(const FDDoSParams& InParams = FDDoSParams());

		/** Feeds the next packet; appends to OutAlerts the time of every alert confirmed by it. */
		void OnPacket(const FPacket& Packet, std::vector<double>& OutAlerts);

	private:
		/** Lost packets revealed by this packet (negative: not usable). */
		double ClientToServerLoss(const FPacket& Packet);
		double ServerToClientLoss(const FPacket& Packet);

		/** Adaptive threshold at a loss-revealing packet with counter S at playing time TEff. */
		double Threshold(double S, double TEff);

		FDDoSParams P;
		double HMin;
		long long Index = 0;          // packets seen

		// loss inference
		int C2SPrev = 0;
		bool bHasAckPrev = false;
		int AckPrev = 0;
		int ForwardAcks = 0;

		// counter (c2s and s2c parts)
		double FirstTime = 0.0, LastTime = 0.0;
		double TEff = 0.0;
		bool bHasLastLoss = false;
		double LastLossTime = 0.0;
		double SC2S = 0.0, SS2C = 0.0;
		bool bRising = false;
		double RisingSince = 0.0;
		std::deque<std::pair<double, double>> Recent; // (time, lost) over LossWindow
		double RecentSum = 0.0;

		// adaptive threshold
		bool bHasRow = false;
		double BaseM = 0.0, BaseM2 = 0.0, PrevS = 0.0, PrevTEff = 0.0;
		bool bFrozen = false;

		std::deque<double> AwaitingEndGuard;
	};

	// ---------------------------------------------------------------------
	// Alerts -> episodes
	// ---------------------------------------------------------------------

	/** Alerts closer than MergeGap seconds form one episode (artifact: scoring.episodes). */
	class FEpisodes
	{
	public:
		explicit FEpisodes(double InMergeGap = 2.0) : MergeGap(InMergeGap) {}

		/** Adds an alert; returns true if it starts a new episode. */
		bool Add(double AlertTime);

	private:
		double MergeGap;
		bool bAny = false;
		double LastAlert = 0.0;
	};
}
