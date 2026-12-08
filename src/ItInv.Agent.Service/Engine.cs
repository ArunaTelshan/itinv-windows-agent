using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace ItInv.Agent.Service;

/// <summary>The PowerShell engine: where it is installed, and running it.</summary>
public static partial class Engine
{
    /// <summary>An installed agent: its folder and version.</summary>
    public sealed record Installed(string Dir, string? Version)
    {
        public string Script => Path.Combine(Dir, "agent.ps1");
    }

    [GeneratedRegex(@"\$AgentVersion = '(\d{1,4}\.\d{1,4}\.\d{1,4})'")]
    private static partial Regex VersionRx();

    /// <summary>
    /// The agent installed on this PC: the folder this service recorded, the one its setup reported, or an
    /// agent installed before the service (by the PowerShell one-liner) found in ProgramData. Null if none.
    /// </summary>
    public static Installed? Find()
    {
        foreach (var file in new[] { Paths.AgentFile, Paths.SetupResult })
        {
            var dir = ReadString(file, "dir");
            if (dir is not null && IsAgentDir(dir)) return new Installed(dir, ReadVersion(dir));
        }
        try
        {
            var pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            foreach (var dir in Directory.EnumerateDirectories(pd))
            {
                if (IsAgentDir(dir)) return new Installed(dir, ReadVersion(dir));
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return null;
    }

    /// <summary>
    /// A folder holding an installed agent: agent.ps1 with the agent's marker and its task name file, in a folder
    /// and file that only SYSTEM and administrators can change. Any user may make a folder in ProgramData, so
    /// without that check a planted agent.ps1 would be run as SYSTEM.
    /// </summary>
    public static bool IsAgentDir(string dir)
    {
        try
        {
            var di = new DirectoryInfo(dir);
            if (!di.Exists || di.Attributes.HasFlag(FileAttributes.ReparsePoint)) return false;
            var script = new FileInfo(Path.Combine(dir, "agent.ps1"));
            if (!script.Exists || script.Attributes.HasFlag(FileAttributes.ReparsePoint) || !File.Exists(Path.Combine(dir, "task.txt"))) return false;
            if (!AdminOnly(di.GetAccessControl()) || !AdminOnly(script.GetAccessControl())) return false;
            return Head(script.FullName).Contains("# INVENTORY-AGENT", StringComparison.Ordinal);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or SystemException) { return false; }
    }

    /// <summary>
    /// An agent folder in ProgramData that this service refuses to run because accounts other than SYSTEM and
    /// administrators can change it (or it is owned by someone else). Null if there is none.
    /// </summary>
    public static string? FindUntrusted()
    {
        try
        {
            var pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            foreach (var dir in Directory.EnumerateDirectories(pd))
            {
                try
                {
                    var script = Path.Combine(dir, "agent.ps1");
                    if (File.Exists(script) && File.Exists(Path.Combine(dir, "task.txt")) && !IsAgentDir(dir)
                        && Head(script).Contains("# INVENTORY-AGENT", StringComparison.Ordinal)) return dir;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return null;
    }

    private const FileSystemRights Changes = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes
        | FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
        | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    /// <summary>Owned by SYSTEM / Administrators, and nobody else is allowed to change it.</summary>
    private static bool AdminOnly(FileSystemSecurity sec)
    {
        static bool Trusted(SecurityIdentifier? s) => s is not null && (s.IsWellKnown(WellKnownSidType.LocalSystemSid) || s.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
        if (!Trusted(sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier)) return false;
        foreach (FileSystemAccessRule r in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (r.AccessControlType != AccessControlType.Allow || Trusted(r.IdentityReference as SecurityIdentifier)) continue;
            const int GenericAllOrWrite = 0x10000000 | 0x40000000;
            if ((r.FileSystemRights & Changes) != 0 || ((int)r.FileSystemRights & GenericAllOrWrite) != 0) return false;
        }
        return true;
    }

    private static string Head(string file, int bytes = 32768)
    {
        using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var buf = new byte[Math.Min(bytes, (int)Math.Min(int.MaxValue, fs.Length))];
        int n = fs.ReadAtLeast(buf, buf.Length, throwOnEndOfStream: false);
        return Encoding.UTF8.GetString(buf, 0, n);
    }

    private static string? ReadVersion(string dir)
    {
        try
        {
            var m = VersionRx().Match(Head(Path.Combine(dir, "agent.ps1"), 262144));
            return m.Success ? m.Groups[1].Value : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    public static string? ReadString(string jsonFile, string name)
    {
        try
        {
            if (!File.Exists(jsonFile)) return null;
            using var doc = JsonDocument.Parse(File.ReadAllBytes(jsonFile).AsMemory().TrimUtf8Bom());
            return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { return null; }
    }

    private static ReadOnlyMemory<byte> TrimUtf8Bom(this Memory<byte> m) =>
        m.Length >= 3 && m.Span[0] == 0xEF && m.Span[1] == 0xBB && m.Span[2] == 0xBF ? m[3..] : m;

    /// <summary>
    /// Start a long-running part of the engine (the live channel, the web filter guard) with Windows PowerShell 5.1,
    /// hidden, without waiting. Its output goes nowhere; it writes its own log.
    /// </summary>
    public static Process Start(string script, IEnumerable<string> args)
    {
        var psi = new ProcessStartInfo(Paths.PowerShell)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(script)!,
        };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", script }) psi.ArgumentList.Add(a);
        foreach (var a in args) psi.ArgumentList.Add(a);
        return Process.Start(psi) ?? throw new InvalidOperationException("PowerShell did not start");
    }

    /// <summary>The result of one engine run.</summary>
    public sealed record RunResult(int ExitCode, bool TimedOut, string Output);

    /// <summary>
    /// Run a script with Windows PowerShell 5.1, hidden, and wait for it (killing the whole process tree after
    /// <paramref name="timeout"/>). The arguments are fixed by this service; nothing comes from a pipe client.
    /// </summary>
    public static async Task<RunResult> RunAsync(string script, IEnumerable<string> args, TimeSpan timeout, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(Paths.PowerShell)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(script)!,
        };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", script }) psi.ArgumentList.Add(a);
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var p = Process.Start(psi) ?? throw new InvalidOperationException("PowerShell did not start");
        var output = new StringBuilder();
        void Keep(string? line) { if (line is null) return; lock (output) { if (output.Length < 16384) output.AppendLine(line); } }
        p.OutputDataReceived += (_, e) => Keep(e.Data);
        p.ErrorDataReceived += (_, e) => Keep(e.Data);
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            await p.WaitForExitAsync(cts.Token);
            return new RunResult(p.ExitCode, false, output.ToString());
        }
        catch (OperationCanceledException)
        {
            try { p.Kill(entireProcessTree: true); } catch (Exception) { }
            return new RunResult(-1, !ct.IsCancellationRequested, output.ToString());
        }
    }
}
