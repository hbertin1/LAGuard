#include "LAGuardNetConnection.h"

#include "LAGuardModule.h"
#include "Engine/NetDriver.h"
#include "SocketSubsystem.h"
#include "SocketTypes.h"

FOnLAGuardPacketHeader ULAGuardNetConnection::OnPacketHeaderReceived;

namespace
{
	// Layout of FNetPacketNotify's packed header (Engine/Private/Net/NetPacketNotify.cpp,
	// FPackedHeader): Seq (14 bits) | AckedSeq (14 bits) | HistoryWordCount - 1 (4 bits),
	// followed by HistoryWordCount 32-bit history words (at most 8 are sent).
	constexpr int32 SeqBits = 14;
	constexpr int32 HistoryWordCountBits = 4;
	constexpr int32 AckSeqShift = HistoryWordCountBits;
	constexpr int32 SeqShift = AckSeqShift + SeqBits;
	constexpr uint32 SeqMask = (1u << SeqBits) - 1;
	constexpr uint32 HistoryWordCountMask = (1u << HistoryWordCountBits) - 1;
	constexpr int32 MaxHistoryWords = 8;

	/** 32 bits at BitPos, in FBitReader order (LSB first). */
	uint32 ReadUInt32At(const uint8* Data, int64 BitPos)
	{
		uint32 Value = 0;
		for (int32 Bit = 0; Bit < 32; ++Bit, ++BitPos)
		{
			Value |= static_cast<uint32>((Data[BitPos >> 3] >> (BitPos & 7)) & 1) << Bit;
		}
		return Value;
	}
}

void ULAGuardNetConnection::ReceivedPacket(FBitReader& Reader, bool bIsReinjectedPacket, bool bDispatchPacket)
{
	// Reinjected packets were already seen when they arrived (the engine re-feeds
	// packets it held to restore their order); internal-ack connections (replays) have
	// no packet header.
	if (!bIsReinjectedPacket && !IsInternalAck() && !Reader.IsError() && OnPacketHeaderReceived.IsBound())
	{
		FLAGuardPacketHeader Header;
		if (PeekPacketHeader(Reader, Header))
		{
			Header.ArrivalTime = GetArrivalTime(Header.bOSTimestamp);
			Header.SizeBytes = static_cast<int32>(Reader.GetNumBytes());
			OnPacketHeaderReceived.Broadcast(this, Header);
		}
	}

	Super::ReceivedPacket(Reader, bIsReinjectedPacket, bDispatchPacket);
}

double ULAGuardNetConnection::GetArrivalTime(bool& bOutOSTimestamp) const
{
	// The OS timestamp is set per packet when net.UseRecvTimestamps=1 (with
	// net.UseRecvMulti=1 on Linux, or net.IpNetDriverUseReceiveThread=1). Without it,
	// packets are timed when the game thread processes them, i.e. once per server frame,
	// and packets arriving within one frame get near-zero inter-arrival times.
	const FPacketTimestamp& OSTime = GetPacketOSReceiveTime();
	if (!OSTime.Timestamp.IsZero())
	{
		if (IsPacketOSReceiveTimeLocal())
		{
			bOutOSTimestamp = true;
			return OSTime.Timestamp.GetTotalSeconds();
		}
		if (ISocketSubsystem* SocketSubsystem = Driver ? Driver->GetSocketSubsystem() : nullptr)
		{
			bOutOSTimestamp = true;
			return SocketSubsystem->TranslatePacketTimestamp(OSTime);
		}
	}

	static bool bWarned = false;
	if (!bWarned)
	{
		bWarned = true;
		UE_LOG(LogLAGuard, Warning, TEXT("No OS receive timestamps: packet arrival times are quantized to the server frame, "
			"which makes LAGuard_LS unreliable. Set net.UseRecvTimestamps=1 with net.UseRecvMulti=1 (Linux) "
			"or net.IpNetDriverUseReceiveThread=1."));
	}
	bOutOSTimestamp = false;
	return FPlatformTime::Seconds();
}

bool ULAGuardNetConnection::PeekPacketHeader(const FBitReader& Reader, FLAGuardPacketHeader& OutHeader)
{
	const int64 Pos = Reader.GetPosBits();
	if (Reader.GetBitsLeft() < 32)
	{
		return false;
	}
	const uint8* Data = Reader.GetData();
	const uint32 Packed = ReadUInt32At(Data, Pos);
	OutHeader.Seq = static_cast<int32>((Packed >> SeqShift) & SeqMask);
	OutHeader.AckedSeq = static_cast<int32>((Packed >> AckSeqShift) & SeqMask);

	const int32 WordCount = FMath::Min(static_cast<int32>(Packed & HistoryWordCountMask) + 1, MaxHistoryWords);
	if (Reader.GetBitsLeft() < 32 * (1 + static_cast<int64>(WordCount)))
	{
		return false;
	}
	OutHeader.HistoryWordCount = WordCount;
	for (int32 Word = 0; Word < WordCount; ++Word)
	{
		OutHeader.History[Word] = ReadUInt32At(Data, Pos + 32 * (1 + static_cast<int64>(Word)));
	}
	return true;
}
