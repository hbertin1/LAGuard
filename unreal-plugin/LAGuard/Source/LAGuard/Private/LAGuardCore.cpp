// LAGuardCore.cpp - see LAGuardCore.h. Line-by-line port of the paper's artifact
// (laguard/lagswitch.py, laguard/ddos.py) for one configuration, processing one
// packet at a time; Tools/LAGuardReplay checks that both give the same alerts.
#include "LAGuardCore.h"

#include <algorithm>
#include <cmath>
#include <limits>

namespace LAGuard
{
	namespace
	{
		const double Ln2 = std::log(2.0);
		const double Inf = std::numeric_limits<double>::infinity();

		/** Forward distance from A to B on the 14-bit sequence circle, in [0, SeqMod). */
		int SeqDistance(int From, int To)
		{
			return ((To - From) % SeqMod + SeqMod) % SeqMod;
		}
	}

	// =====================================================================
	// LAGuard_LS
	// =====================================================================

	FLAGuardLS::FLAGuardLS(const FLSParams& InParams)
		: P(InParams)
	{
	}

	double FLAGuardLS::RequiredSamples() const
	{
		// Rate-aware effective sample count: at most half of what a profile of half-life
		// TauGap can reach at the flow's mean IAT (slow flows would never reach NEffMin).
		const double MeanDt = (bHasMeanIAT && std::isfinite(MeanIAT) && MeanIAT > 0) ? MeanIAT : std::max(P.Eps, P.TauGap);
		const double X = std::log(2.0) * MeanDt / P.TauGap;
		const double Denom = X < 700 ? -std::expm1(-X) : 1.0;
		return std::min(P.NEffMin, 0.5 * (1.0 / std::max(Denom, 1e-15)));
	}

	bool FLAGuardLS::ProfileReady(double T) const
	{
		return N >= P.WarmupPackets && bHasMean && NEff >= RequiredSamples() && T - FirstTime >= P.WarmTime;
	}

	void FLAGuardLS::OnPacket(const FPacket& Packet, std::vector<double>& OutAlerts)
	{
		const double T = Packet.Time;
		if (!bStarted)                                   // the first packet only starts the clock
		{
			bStarted = true;
			FirstTime = LastTime = T;
			SeqCur = Packet.Seq;
			return;
		}
		const int SeqPrev = SeqCur;
		SeqCur = Packet.Seq;
		if (!Packet.bPlaying)                            // warm-up packets only advance the clock
		{
			LastTime = T;
			return;
		}

		const double Dt = std::max(0.0, T - LastTime);
		const bool bIdle = Dt > P.IdleReset;
		const double X = std::log(Dt + P.Eps);

		// --- gap stage: score against the profile before it learns this packet
		bool bGapScored = false;
		double GapM = 0.0, GapSd = 0.0, GapZ = 0.0;
		if (Dt >= P.GapMin && ProfileReady(T))
		{
			bGapScored = true;
			GapM = M;
			GapSd = std::max(std::sqrt(std::max(V, 0.0)), P.MinStd);
			GapZ = (X - GapM) / GapSd;
		}

		// --- the burst profile learns non-gap packets only
		if (!(Dt >= P.GapMin || bIdle))
		{
			if (!bHasBurst)
			{
				bHasBurst = true;
				MBurst = X;
			}
			else
			{
				MBurst += (1.0 - std::pow(2.0, -Dt / P.TauBurst)) * (X - MBurst);
			}
		}

		// --- open candidates: inside the burst window, then the recovery check
		std::vector<FCandidate> Still;
		for (FCandidate& C : Pending)
		{
			if (C.After < 0)
			{
				if (C.Seen >= C.Limit)
				{
					continue;                            // the window never closed
				}
				C.Seen++;
				const int Offset = SeqDistance(C.Seq0, SeqCur);
				if (SeqMod / 2 >= Offset && Offset > C.Window)
				{
					C.After = 0;                         // first packet after the window
				}
				else
				{
					if (bHasBurst && MBurst < C.MinBurst)
					{
						C.MinBurst = MBurst;
					}
					Still.push_back(C);
					continue;
				}
			}
			if (std::abs(X - C.M) > P.RecoveryK * C.Sd)
			{
				continue;                                // no return to normal
			}
			C.After++;
			if (C.After >= P.RecoveryPackets)
			{
				const double Depth = std::isfinite(C.MinBurst) ? (C.M - C.MinBurst) / C.Sd : -Inf;
				if (C.Z > P.KGap && Depth > P.KBurst)
				{
					OutAlerts.push_back(C.Time);          // confirmed lag switch, at the time of the gap
				}
			}
			else
			{
				Still.push_back(C);
			}
		}
		Pending.swap(Still);

		// --- new candidate: needs the sending rate before the gap
		const double T0 = T - Dt;                        // last packet before this one
		while (!RecentSeq.empty() && RecentSeq.front().first < T0 - P.RateWindow)
		{
			RecentSeq.pop_front();
		}
		if (bGapScored && GapZ > P.KGap && RecentSeq.size() >= 2)
		{
			const double Ta = RecentSeq.front().first;
			const int Sa = RecentSeq.front().second;
			if (RecentSeq.back().first - Ta > 0.5 * P.RateWindow && T0 > Ta)
			{
				const double Rate = SeqDistance(Sa, SeqPrev) / (T0 - Ta);
				if (Rate > 0)
				{
					const double Expected = Rate * Dt;   // packets held during the gap
					FCandidate C;
					C.Time = T;
					C.Z = GapZ;
					C.M = GapM;
					C.Sd = GapSd;
					C.Seq0 = SeqPrev;
					C.Window = static_cast<int>(std::ceil(P.WindowFactor * Expected));
					C.Limit = static_cast<int>(4 * Expected) + 50;
					C.MinBurst = Inf;
					Pending.push_back(C);
				}
			}
		}
		RecentSeq.emplace_back(T, SeqCur);

		// --- the gap profile learns this packet (silences longer than IdleReset are not learned)
		const double Decay = std::exp(-std::log(2.0) * Dt / P.TauGap);
		NEff = NEff * Decay + 1.0;
		if (!bIdle)
		{
			if (!bHasMean)
			{
				bHasMean = true;
				M = X;
				V = 0.0;
			}
			else
			{
				const double Alpha = 1.0 - Decay;
				const double Old = M;
				M += Alpha * (X - Old);
				V = (1.0 - Alpha) * (V + Alpha * (X - Old) * (X - Old));
			}
		}
		N++;
		if (!bHasMeanIAT)
		{
			bHasMeanIAT = true;
			MeanIAT = Dt;
		}
		else
		{
			const double A = 1 - std::exp(-Ln2 * Dt / std::max(P.TauMeanIAT, P.Eps));
			MeanIAT = MeanIAT + A * (Dt - MeanIAT);
		}
		LastTime = T;
	}

	// =====================================================================
	// LAGuard_DDoS
	// =====================================================================

	FLAGuardDDoS::FLAGuardDDoS(const FDDoSParams& InParams)
		: P(InParams)
		, HMin(InParams.RMin * InParams.Tau / std::log(2.0))
	{
	}

	double FLAGuardDDoS::ClientToServerLoss(const FPacket& Packet)
	{
		// After MinEstablished packets, a newer Seq reveals (delta - 1) lost packets;
		// late and duplicate packets reveal nothing.
		const int Cur = Packet.Seq % SeqMod;
		if (Index < P.MinEstablished)
		{
			return -1;
		}
		if (Index == P.MinEstablished)
		{
			C2SPrev = Cur;
			return -1;
		}
		const int Delta = SeqDistance(C2SPrev, Cur);
		if (Delta == 0 || Delta > SeqMod / 2)
		{
			return -1;
		}
		C2SPrev = Cur;
		return Delta - 1;
	}

	double FLAGuardDDoS::ServerToClientLoss(const FPacket& Packet)
	{
		// UE semantics (FNetPacketNotify): history bit k is the delivery status of server
		// packet AckedSeq - k. A newer AckedSeq covers the packets since the previous one;
		// those whose bit is 0 were lost. Used once MinEstablished forward ACKs were seen
		// and all the covered bits are present.
		const int Cur = Packet.AckedSeq % SeqMod;
		if (!bHasAckPrev)
		{
			bHasAckPrev = true;
			AckPrev = Cur;
			return -1;
		}
		const int Delta = SeqDistance(AckPrev, Cur);
		if (Delta == 0 || Delta > SeqMod / 2)
		{
			return -1;                                   // duplicate or older ACK
		}
		const int NumBits = std::max(0, std::min(Packet.HistoryWords, MaxHistoryWords)) * 32;
		const int Known = std::min(Delta, NumBits);
		int Missing = 0;
		for (int K = 0; K < Known; ++K)                   // packets Cur, Cur-1, ..., Prev+1
		{
			if (((Packet.History[K / 32] >> (K % 32)) & 1u) == 0)
			{
				Missing++;
			}
		}
		ForwardAcks++;
		AckPrev = Cur;
		return (ForwardAcks >= P.MinEstablished && Known == Delta) ? Missing : -1;
	}

	double FLAGuardDDoS::Threshold(double S, double TEffNow)
	{
		// Continuous-time EWMA (half-life TauBase) of S(t) and S(t)^2. Between two
		// loss-revealing packets S only decays (S0 2^(-u/Tau)), so the update over the
		// interval is integrated in closed form.
		const double Al = std::log(2.0) / P.Tau;
		const double Lam = std::log(2.0) / P.TauBase;
		auto Gain = [Lam](double Rate, double D, double El)
		{
			// Lam * integral_0^D exp(-Lam (D - u)) exp(-Rate u) du, and its limit Rate -> Lam
			if (std::abs(Lam - Rate) < 1e-9 * Lam)
			{
				return Lam * D * El;
			}
			return Lam * (std::exp(-Rate * D) - El) / (Lam - Rate);
		};

		if (!bHasRow)
		{
			bHasRow = true;
			PrevTEff = TEffNow;
		}
		const double D = TEffNow - PrevTEff;
		if (D > 0 && !bFrozen)                           // frozen: an attack does not raise its own threshold
		{
			const double El = std::exp(-Lam * D);
			if (PrevS > 0)
			{
				const double NewM = BaseM * El + PrevS * Gain(Al, D, El);
				const double NewM2 = BaseM2 * El + PrevS * PrevS * Gain(2 * Al, D, El);
				BaseM = NewM;
				BaseM2 = NewM2;
			}
			else
			{
				BaseM *= El;
				BaseM2 *= El;
			}
		}
		const double H = std::max(HMin, BaseM + P.K * std::sqrt(std::max(BaseM2 - BaseM * BaseM, 0.0)));
		bFrozen = S >= H;
		PrevS = S;
		PrevTEff = TEffNow;
		return H;
	}

	void FLAGuardDDoS::OnPacket(const FPacket& Packet, std::vector<double>& OutAlerts)
	{
		const double T = Packet.Time;

		// alerts waiting for the end guard: the flow is still alive EndGuard s later
		while (!AwaitingEndGuard.empty() && AwaitingEndGuard.front() < T - P.EndGuard)
		{
			OutAlerts.push_back(AwaitingEndGuard.front());
			AwaitingEndGuard.pop_front();
		}

		// loss inference runs on every packet (also during warm-up)
		const double LostC2S = ClientToServerLoss(Packet);
		const double LostS2C = ServerToClientLoss(Packet);
		const long long I = Index++;

		if (I == 0)                                       // the first packet only starts the clock
		{
			FirstTime = LastTime = T;
			bHasLastLoss = !Packet.bPlaying;
			LastLossTime = T;
			return;
		}
		if (!Packet.bPlaying)                             // warm-up: the counter is frozen
		{
			LastTime = T;
			bHasLastLoss = true;
			LastLossTime = T;
			bRising = false;
			return;
		}

		const double Dt = std::max(0.0, T - LastTime);
		TEff += Dt;
		const double IncC2S = LostC2S >= 0 ? LostC2S : 0.0;
		const double IncS2C = LostS2C >= 0 ? LostS2C : 0.0;
		const double LostNow = IncC2S + IncS2C;

		// LossDecay counter
		const double Before = SC2S + SS2C;
		const double SinceLast = std::max(0.0, T - (bHasLastLoss ? LastLossTime : T));
		const double Decay = std::exp(-Ln2 * SinceLast / P.Tau);
		SC2S = SC2S * Decay + IncC2S;
		SS2C = SS2C * Decay + IncS2C;
		bHasLastLoss = true;
		LastLossTime = T;
		const double S = SC2S + SS2C;
		if (S > 0 && S >= Before)
		{
			if (!bRising)
			{
				bRising = true;
				RisingSince = T;
			}
		}
		else
		{
			bRising = false;
		}

		// lost packets over the last LossWindow seconds
		Recent.emplace_back(T, LostNow);
		RecentSum += LostNow;
		while (!Recent.empty() && Recent.front().first < T - P.LossWindow)
		{
			RecentSum -= Recent.front().second;
			Recent.pop_front();
		}

		if (LostNow > 0)                                  // only packets revealing loss can alert
		{
			const double H = Threshold(S, TEff);
			const bool bGuards = Dt <= P.IdleReset && T - FirstTime >= P.WarmTime && RecentSum >= P.MinLostInWindow;
			const double S2CShare = S > 0 ? SS2C / S : 0.0;
			const double NonRecovering = bRising ? T - RisingSince : -Inf;
			if (S >= H && bGuards && S2CShare >= P.MinS2CShare && NonRecovering >= P.NonRecovery)
			{
				AwaitingEndGuard.push_back(T);
			}
		}
		LastTime = T;
	}

	// =====================================================================
	// Episodes
	// =====================================================================

	bool FEpisodes::Add(double AlertTime)
	{
		// Alerts may be confirmed slightly out of order (a lag-switch candidate is
		// confirmed after its burst window); an alert earlier than the last one belongs
		// to the current episode.
		const bool bNew = !bAny || AlertTime > LastAlert + MergeGap;
		bAny = true;
		LastAlert = std::max(LastAlert, AlertTime);
		return bNew;
	}
}
