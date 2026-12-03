#include "LAGuardSubsystem.h"

#include "LAGuardModule.h"
#include "LAGuardSettings.h"
#include "Engine/GameInstance.h"
#include "Engine/NetConnection.h"
#include "Engine/NetDriver.h"
#include "Engine/World.h"
#include "GameFramework/PlayerController.h"

namespace
{
	/** How often a player's score is re-evaluated (old episodes leave the window), s. */
	constexpr double ScoreUpdatePeriod = 1.0;

	/** How often the states of closed connections are dropped, s. */
	constexpr double CleanupPeriod = 10.0;
}

void ULAGuardSubsystem::Initialize(FSubsystemCollectionBase& Collection)
{
	Super::Initialize(Collection);

	if (IsRunningCommandlet())
	{
		return;
	}

	const ULAGuardSettings* Settings = GetDefault<ULAGuardSettings>();
	if (!Settings->bEnabled || (!Settings->bDetectLagSwitch && !Settings->bDetectDDoS))
	{
		UE_LOG(LogLAGuard, Log, TEXT("LAGuard disabled in the settings."));
		return;
	}

	LSParams.TauGap = Settings->LagSwitchTauGap;
	LSParams.TauBurst = Settings->LagSwitchTauBurst;
	LSParams.KGap = Settings->LagSwitchKGap;
	LSParams.KBurst = Settings->LagSwitchKBurst;
	DDoSParams.Tau = Settings->DDoSTau;
	DDoSParams.K = Settings->DDoSK;
	bDetectLagSwitch = Settings->bDetectLagSwitch;
	bDetectDDoS = Settings->bDetectDDoS;
	EpisodeMergeGap = Settings->EpisodeMergeGap;
	ActionEpisodes = FMath::Max(1, Settings->ActionEpisodes);
	ActionWindowSeconds = Settings->ActionWindowMinutes * 60.0;

	// Bound on every instance (clients included): the handler only processes the
	// connections of a server net driver, so the subsystem does nothing on clients.
	PacketHeaderHandle = ULAGuardNetConnection::OnPacketHeaderReceived.AddUObject(this, &ULAGuardSubsystem::HandlePacketHeader);

	UE_LOG(LogLAGuard, Log, TEXT("LAGuard: LS=%d (tau_G=%g tau_B=%g k_G=%g k_B=%g), DDoS=%d (tau=%g k=%g)"),
		bDetectLagSwitch, LSParams.TauGap, LSParams.TauBurst, LSParams.KGap, LSParams.KBurst,
		bDetectDDoS, DDoSParams.Tau, DDoSParams.K);
}

void ULAGuardSubsystem::Deinitialize()
{
	if (PacketHeaderHandle.IsValid())
	{
		ULAGuardNetConnection::OnPacketHeaderReceived.Remove(PacketHeaderHandle);
		PacketHeaderHandle.Reset();
	}
	Connections.Empty();

	Super::Deinitialize();
}

void ULAGuardSubsystem::HandlePacketHeader(UNetConnection* Connection, const FLAGuardPacketHeader& Header)
{
	// Only the clients' packets received by a server, and only those of this game
	// instance (several game instances share the static delegate in PIE).
	const UNetDriver* Driver = Connection ? Connection->Driver : nullptr;
	if (!Driver || !Driver->IsServer())
	{
		return;
	}
	if (const UWorld* World = Driver->GetWorld())
	{
		if (World->GetGameInstance() != GetGameInstance())
		{
			return;
		}
	}

	TUniquePtr<FConnectionState>& Slot = Connections.FindOrAdd(Connection);
	if (!Slot)
	{
		Slot = MakeUnique<FConnectionState>(LSParams, DDoSParams, EpisodeMergeGap);
	}
	FConnectionState& State = *Slot;
	State.Player = Cast<APlayerController>(Connection->PlayerController);   // null until the player has logged in

	// The detectors read the packets in arrival order: times never decrease.
	LAGuard::FPacket Packet;
	Packet.Time = FMath::Max(Header.ArrivalTime, State.LastArrivalTime);
	Packet.Seq = Header.Seq;
	Packet.AckedSeq = Header.AckedSeq;
	Packet.HistoryWords = FMath::Min(Header.HistoryWordCount, LAGuard::MaxHistoryWords);
	for (int32 Word = 0; Word < Packet.HistoryWords; ++Word)
	{
		Packet.History[Word] = Header.History[Word];
	}
	Packet.bPlaying = true;   // match phases (warm-up) are not distinguished in game
	State.LastArrivalTime = Packet.Time;

	LagSwitchAlerts.clear();
	DDoSAlerts.clear();
	if (bDetectLagSwitch)
	{
		State.LagSwitch.OnPacket(Packet, LagSwitchAlerts);
	}
	if (bDetectDDoS)
	{
		State.DDoS.OnPacket(Packet, DDoSAlerts);
	}

	// lag switches -> episodes -> player score
	bool bNewEpisode = false;
	for (double AlertTime : LagSwitchAlerts)
	{
		if (State.LagSwitchEpisodes.Add(AlertTime))
		{
			State.LagSwitchEpisodeStarts.Add(AlertTime);
			bNewEpisode = true;
			UE_LOG(LogLAGuard, Log, TEXT("LAGuard_LS: lag switch by %s at %.3f (episode %d)"),
				*GetNameSafe(State.Player.Get()), AlertTime, State.LagSwitchEpisodeStarts.Num());
			if (State.Player.IsValid())
			{
				OnLagSwitchEpisode.Broadcast(State.Player.Get(), AlertTime, State.LagSwitchEpisodeStarts.Num());
			}
		}
	}
	if (bDetectLagSwitch && (bNewEpisode || Packet.Time >= State.NextScoreUpdate))
	{
		UpdateLagSwitchScore(State, Packet.Time);
		State.NextScoreUpdate = Packet.Time + ScoreUpdatePeriod;
	}

	// DoS -> episodes -> the player is a victim
	for (double AlertTime : DDoSAlerts)
	{
		if (State.DDoSEpisodes.Add(AlertTime))
		{
			UE_LOG(LogLAGuard, Log, TEXT("LAGuard_DDoS: %s is under attack at %.3f"),
				*GetNameSafe(State.Player.Get()), AlertTime);
			if (State.Player.IsValid())
			{
				OnPlayerUnderAttack.Broadcast(State.Player.Get(), AlertTime);
			}
		}
	}

	// State must not be used after this point: the cleanup may free it.
	if (Packet.Time >= NextCleanupTime)
	{
		NextCleanupTime = Packet.Time + CleanupPeriod;
		RemoveClosedConnections();
	}
}

void ULAGuardSubsystem::UpdateLagSwitchScore(FConnectionState& State, double Now)
{
	APlayerController* Player = State.Player.Get();
	if (!Player)
	{
		return;   // retried at the next update
	}

	int32 RecentEpisodes = 0;
	for (double Start : State.LagSwitchEpisodeStarts)
	{
		RecentEpisodes += (Now - Start <= ActionWindowSeconds) ? 1 : 0;
	}
	const float Score = FMath::Min(100.f, 100.f * static_cast<float>(RecentEpisodes) / static_cast<float>(ActionEpisodes));

	if (Score != State.Score)
	{
		State.Score = Score;
		OnLagSwitchScoreChanged.Broadcast(Player, Score);
	}
}

void ULAGuardSubsystem::RemoveClosedConnections()
{
	for (auto It = Connections.CreateIterator(); It; ++It)
	{
		const UNetConnection* Connection = It.Key().Get();
		if (!Connection || Connection->GetConnectionState() == USOCK_Closed)
		{
			It.RemoveCurrent();
		}
	}
}

const ULAGuardSubsystem::FConnectionState* ULAGuardSubsystem::FindState(const APlayerController* Player) const
{
	if (!Player)
	{
		return nullptr;
	}
	for (const auto& Pair : Connections)
	{
		if (Pair.Value && Pair.Value->Player.Get() == Player)
		{
			return Pair.Value.Get();
		}
	}
	return nullptr;
}

float ULAGuardSubsystem::GetLagSwitchScore(const APlayerController* Player) const
{
	const FConnectionState* State = FindState(Player);
	return State ? State->Score : 0.f;
}

int32 ULAGuardSubsystem::GetLagSwitchEpisodeCount(const APlayerController* Player) const
{
	const FConnectionState* State = FindState(Player);
	return State ? State->LagSwitchEpisodeStarts.Num() : 0;
}
