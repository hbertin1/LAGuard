#pragma once

#include "CoreMinimal.h"
#include "Subsystems/GameInstanceSubsystem.h"
#include "LAGuardCore.h"
#include "LAGuardNetConnection.h"
#include "LAGuardSubsystem.generated.h"

class APlayerController;
class UNetConnection;

/** A new lag-switch episode of Player started at Time (s); EpisodeCount = the player's episodes so far. */
DECLARE_DYNAMIC_MULTICAST_DELEGATE_ThreeParams(FOnLAGuardLagSwitch, APlayerController*, Player, double, Time, int32, EpisodeCount);

/** Player's lag-switch score (0-100) changed. */
DECLARE_DYNAMIC_MULTICAST_DELEGATE_TwoParams(FOnLAGuardScore, APlayerController*, Player, float, Score);

/** A new DoS episode against Player (the VICTIM, not a cheater) started at Time (s). */
DECLARE_DYNAMIC_MULTICAST_DELEGATE_TwoParams(FOnLAGuardUnderAttack, APlayerController*, Player, double, Time);

/**
 * LAGuard (Loss-And-Gap guard): the server-side network detectors of the paper.
 *
 *  - LAGuard_LS flags lag switches from the gaps and bursts of a client's packets.
 *    Its alerts are merged into episodes and turned into the player's lag-switch
 *    score: 100 * (episodes within ActionWindowMinutes) / ActionEpisodes, i.e. with the
 *    defaults 33 per episode and 100 at 3 episodes within 30 minutes.
 *
 *  - LAGuard_DDoS flags the VICTIM of a DoS attack from the packet loss on its link.
 *    The victim is not a cheater: each new episode is reported with OnPlayerUnderAttack.
 *
 * Both run on the header of every client packet (ULAGuardNetConnection), per connection,
 * on the server only. The detection logic is in LAGuardCore (no Unreal dependency; the
 * same code is checked against the paper's artifact by Tools/LAGuardReplay).
 */
UCLASS()
class LAGUARD_API ULAGuardSubsystem : public UGameInstanceSubsystem
{
	GENERATED_BODY()

public:
	virtual void Initialize(FSubsystemCollectionBase& Collection) override;
	virtual void Deinitialize() override;

	/** Current lag-switch score (0-100) of the player; 0 if unknown. */
	UFUNCTION(BlueprintCallable, Category = "LAGuard")
	float GetLagSwitchScore(const APlayerController* Player) const;

	/** Number of lag-switch episodes of the player since it connected. */
	UFUNCTION(BlueprintCallable, Category = "LAGuard")
	int32 GetLagSwitchEpisodeCount(const APlayerController* Player) const;

	UPROPERTY(BlueprintAssignable, Category = "LAGuard")
	FOnLAGuardLagSwitch OnLagSwitchEpisode;

	UPROPERTY(BlueprintAssignable, Category = "LAGuard")
	FOnLAGuardScore OnLagSwitchScoreChanged;

	UPROPERTY(BlueprintAssignable, Category = "LAGuard")
	FOnLAGuardUnderAttack OnPlayerUnderAttack;

private:
	/** Detector state of one client connection. */
	struct FConnectionState
	{
		FConnectionState(const LAGuard::FLSParams& LSParams, const LAGuard::FDDoSParams& DDoSParams, double MergeGap)
			: LagSwitch(LSParams), DDoS(DDoSParams), LagSwitchEpisodes(MergeGap), DDoSEpisodes(MergeGap)
		{
		}

		LAGuard::FLAGuardLS LagSwitch;
		LAGuard::FLAGuardDDoS DDoS;
		LAGuard::FEpisodes LagSwitchEpisodes;
		LAGuard::FEpisodes DDoSEpisodes;

		/** Start times of the lag-switch episodes (for the score). */
		TArray<double> LagSwitchEpisodeStarts;

		double LastArrivalTime = 0.0;
		double NextScoreUpdate = 0.0;
		float Score = 0.f;
		TWeakObjectPtr<APlayerController> Player;
	};

	void HandlePacketHeader(UNetConnection* Connection, const FLAGuardPacketHeader& Header);

	/** Recomputes the player's lag-switch score and broadcasts it if it changed. */
	void UpdateLagSwitchScore(FConnectionState& State, double Now);

	void RemoveClosedConnections();

	const FConnectionState* FindState(const APlayerController* Player) const;

	TMap<TWeakObjectPtr<UNetConnection>, TUniquePtr<FConnectionState>> Connections;

	LAGuard::FLSParams LSParams;
	LAGuard::FDDoSParams DDoSParams;
	bool bDetectLagSwitch = true;
	bool bDetectDDoS = true;
	double EpisodeMergeGap = 2.0;
	int32 ActionEpisodes = 3;
	double ActionWindowSeconds = 30.0 * 60.0;

	/** Alerts of the packet being processed (reused to avoid allocations). */
	std::vector<double> LagSwitchAlerts;
	std::vector<double> DDoSAlerts;

	double NextCleanupTime = 0.0;
	FDelegateHandle PacketHeaderHandle;
};
