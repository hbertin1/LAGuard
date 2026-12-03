#pragma once

#include "CoreMinimal.h"
#include "IpConnection.h"
#include "LAGuardNetConnection.generated.h"

/** Header fields of one received packet (FNetPacketNotify header), and its arrival time. */
struct FLAGuardPacketHeader
{
	/** Arrival time (s, FPlatformTime clock): the OS receive timestamp when available, else the processing time. */
	double ArrivalTime = 0.0;

	/** True if ArrivalTime is the OS receive timestamp (see net.UseRecvTimestamps). */
	bool bOSTimestamp = false;

	/** Packet sequence number (14 bits). */
	int32 Seq = 0;

	/** Last packet of ours that the sender acknowledges (14 bits). */
	int32 AckedSeq = 0;

	/** Number of valid words in History. */
	int32 HistoryWordCount = 0;

	/** Ack history: bit k (LSB first, 32 bits per word) = our packet AckedSeq - k was received. */
	uint32 History[8] = {};

	int32 SizeBytes = 0;
};

DECLARE_MULTICAST_DELEGATE_TwoParams(FOnLAGuardPacketHeader, UNetConnection*, const FLAGuardPacketHeader&);

/**
 * IP connection that reads the packet header of every received packet before the
 * engine processes it, and passes it to LAGuard (ULAGuardSubsystem).
 *
 * Enable it in the project's DefaultEngine.ini:
 *   [/Script/OnlineSubsystemUtils.IpNetDriver]
 *   NetConnectionClassName="/Script/LAGuard.LAGuardNetConnection"
 */
UCLASS()
class LAGUARD_API ULAGuardNetConnection : public UIpConnection
{
	GENERATED_BODY()

public:
	virtual void ReceivedPacket(FBitReader& Reader, bool bIsReinjectedPacket = false, bool bDispatchPacket = true) override;

	/** Header and arrival time of every received packet. */
	static FOnLAGuardPacketHeader OnPacketHeaderReceived;

private:
	/** Arrival time of the packet being processed; sets bOutOSTimestamp if it comes from the OS. */
	double GetArrivalTime(bool& bOutOSTimestamp) const;

	/** Reads the packet header at the reader's position without consuming it. */
	static bool PeekPacketHeader(const FBitReader& Reader, FLAGuardPacketHeader& OutHeader);
};
