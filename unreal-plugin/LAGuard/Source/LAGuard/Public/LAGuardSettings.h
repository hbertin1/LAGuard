#pragma once

#include "CoreMinimal.h"
#include "Engine/DeveloperSettings.h"
#include "LAGuardSettings.generated.h"

/**
 * LAGuard settings (Project Settings > Plugins > LAGuard, saved in DefaultGame.ini).
 * Defaults: the reference configurations of the paper. The fixed safeguards are in
 * LAGuardCore.h (FLSParams / FDDoSParams).
 */
UCLASS(config = Game, defaultconfig, meta = (DisplayName = "LAGuard"))
class LAGUARD_API ULAGuardSettings : public UDeveloperSettings
{
	GENERATED_BODY()

public:
	virtual FName GetCategoryName() const override { return TEXT("Plugins"); }

	/** Run the detectors (server only). */
	UPROPERTY(config, EditAnywhere, Category = "General")
	bool bEnabled = true;

	/** Run LAGuard_LS (lag switches). */
	UPROPERTY(config, EditAnywhere, Category = "General")
	bool bDetectLagSwitch = true;

	/** Run LAGuard_DDoS (DoS attacks against players). */
	UPROPERTY(config, EditAnywhere, Category = "General")
	bool bDetectDDoS = true;

	/** LAGuard_LS: half-life of the gap profile, tau_G (s). */
	UPROPERTY(config, EditAnywhere, Category = "Lag switch", meta = (ClampMin = "0.01"))
	double LagSwitchTauGap = 1.0;

	/** LAGuard_LS: half-life of the burst profile, tau_B (s). */
	UPROPERTY(config, EditAnywhere, Category = "Lag switch", meta = (ClampMin = "0.0001"))
	double LagSwitchTauBurst = 0.003;

	/** LAGuard_LS: gap score threshold, k_G. */
	UPROPERTY(config, EditAnywhere, Category = "Lag switch")
	double LagSwitchKGap = 3.5;

	/** LAGuard_LS: burst depth threshold, k_B. */
	UPROPERTY(config, EditAnywhere, Category = "Lag switch")
	double LagSwitchKBurst = 1.75;

	/** LAGuard_DDoS: half-life of the LossDecay counter, tau (s). */
	UPROPERTY(config, EditAnywhere, Category = "DoS", meta = (ClampMin = "0.01"))
	double DDoSTau = 5.0;

	/** LAGuard_DDoS: threshold = max(h_min, m + k sd). */
	UPROPERTY(config, EditAnywhere, Category = "DoS")
	double DDoSK = 8.0;

	/** Alerts of a player closer than this form one episode (s). */
	UPROPERTY(config, EditAnywhere, Category = "Player decision", meta = (ClampMin = "0"))
	double EpisodeMergeGap = 2.0;

	/** Lag-switch episodes within the window for a score of 100 (paper: action at 3 within 30 min). */
	UPROPERTY(config, EditAnywhere, Category = "Player decision", meta = (ClampMin = "1"))
	int32 ActionEpisodes = 3;

	/** Window over which lag-switch episodes are counted (minutes). */
	UPROPERTY(config, EditAnywhere, Category = "Player decision", meta = (ClampMin = "1"))
	double ActionWindowMinutes = 30.0;
};
