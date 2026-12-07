using System.Security.AccessControl;
using System.Security.Principal;

namespace ItInv.Agent.Service;

/// <summary>Where things are. Nothing here comes from a client of the pipe.</summary>
public static class Paths
{
    public const string ServiceName = "ItInvAgent";

    /// <summary>Written by the installer (SERVERURL / ENROLLTOKEN); moved into <see cref="SetupFile"/> and deleted at start.</summary>
    public const string SetupRegKey = @"SOFTWARE\IT Inventory Agent\Setup";

    /// <summary>The service's own folder: SYSTEM and administrators only.</summary>
    public static string DataDir { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "IT Inventory Agent Service");

    public static string SetupFile => Path.Combine(DataDir, "setup.json");
    public static string SetupResult => Path.Combine(DataDir, "setup-result.json");
    public static string AgentFile => Path.Combine(DataDir, "agent.json");

    /// <summary>The engine template that came with this installation (publisher's file, values not filled in).</summary>
    public static string EngineTemplate => Path.Combine(AppContext.BaseDirectory, "engine", "agent-template.ps1");

    /// <summary>Windows PowerShell 5.1 from System32, never a powershell.exe found on PATH.</summary>
    public static string PowerShell => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");

    /// <summary>Create the data folder with SYSTEM + Administrators only (no inherited access), or fix it.</summary>
    public static void EnsureDataDir()
    {
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(true, false);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        sec.SetOwner(admins);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        var dir = new DirectoryInfo(DataDir);
        if (!dir.Exists) dir.Create(sec);
        else dir.SetAccessControl(sec);
    }
}
