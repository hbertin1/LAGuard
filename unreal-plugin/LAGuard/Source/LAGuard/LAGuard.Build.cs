using UnrealBuildTool;

public class LAGuard : ModuleRules
{
	public LAGuard(ReadOnlyTargetRules Target) : base(Target)
	{
		PCHUsage = PCHUsageMode.UseExplicitOrSharedPCHs;

		PublicDependencyModuleNames.AddRange(new string[]
		{
			"Core",
			"CoreUObject",
			"Engine",
			"DeveloperSettings",
			"NetCore",
			"OnlineSubsystemUtils",
			"Sockets"
		});
	}
}
