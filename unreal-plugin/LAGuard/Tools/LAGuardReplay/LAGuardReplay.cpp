// LAGuardReplay.cpp - replays captured client-to-server packets through the
// in-game LAGuard detectors (LAGuardCore.cpp) and writes their alerts, so that
// replay_check.py can compare them with the paper's Python artifact.
//
// Input (text, one line per item):
//   F <flow id>
//   <time> <seq> <acked seq> <history words> <word 0> ... <word 7> <playing 0/1>
// Output (text):
//   <flow id> LS|DDoS <alert time>
//
// Build, from this directory:
//   Windows (Developer Command Prompt for VS):
//     cl /O2 /EHsc /std:c++17 /I..\..\Source\LAGuard\Public LAGuardReplay.cpp ..\..\Source\LAGuard\Private\LAGuardCore.cpp
//   Linux / macOS:
//     g++ -O2 -std=c++17 -I../../Source/LAGuard/Public LAGuardReplay.cpp ../../Source/LAGuard/Private/LAGuardCore.cpp -o LAGuardReplay
#include "LAGuardCore.h"

#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

namespace
{
	struct FFlow
	{
		std::string Id;
		LAGuard::FLAGuardLS LagSwitch;
		LAGuard::FLAGuardDDoS DDoS;
	};

	void WriteAlerts(std::ofstream& Out, const std::string& Id, const char* Detector, const std::vector<double>& Alerts)
	{
		for (double T : Alerts)
		{
			Out << Id << ' ' << Detector << ' ' << std::setprecision(17) << T << '\n';
		}
	}
}

int main(int Argc, char** Argv)
{
	if (Argc != 3)
	{
		std::cerr << "usage: LAGuardReplay <packets.txt> <alerts.txt>\n";
		return 2;
	}
	std::ifstream In(Argv[1]);
	std::ofstream Out(Argv[2]);
	if (!In || !Out)
	{
		std::cerr << "cannot open input or output\n";
		return 1;
	}

	std::unique_ptr<FFlow> Flow;
	std::vector<double> Alerts;
	std::string Line;
	long long Packets = 0;
	while (std::getline(In, Line))
	{
		if (Line.empty())
		{
			continue;
		}
		if (Line[0] == 'F')
		{
			Flow = std::make_unique<FFlow>();
			Flow->Id = Line.substr(2);
			continue;
		}
		std::istringstream Fields(Line);
		LAGuard::FPacket Packet;
		int Playing = 1;
		Fields >> Packet.Time >> Packet.Seq >> Packet.AckedSeq >> Packet.HistoryWords;
		for (uint32_t& Word : Packet.History)
		{
			Fields >> Word;
		}
		Fields >> Playing;
		Packet.bPlaying = Playing != 0;

		Alerts.clear();
		Flow->LagSwitch.OnPacket(Packet, Alerts);
		WriteAlerts(Out, Flow->Id, "LS", Alerts);
		Alerts.clear();
		Flow->DDoS.OnPacket(Packet, Alerts);
		WriteAlerts(Out, Flow->Id, "DDoS", Alerts);
		Packets++;
	}
	std::cout << "replayed " << Packets << " packets\n";
	return 0;
}
