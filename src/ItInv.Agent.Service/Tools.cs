using System.Collections.Concurrent;
using System.Diagnostics;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ItInv.Agent.Service;

/// <summary>
/// Self-service tools the desktop app may ask for. The service runs them as the system, so the person needs no admin
/// rights. Rules:
///  - only the fixed ids below exist; none takes a path, a command or a name from the caller;
///  - a tool runs only when IT switched it on: the "tools" list in app-info.json, which the agent writes from a block
///    signed with the PC's own key (and which only SYSTEM / administrators can change);
///  - one tool at a time, each at most once per few minutes on the PC;
///  - every run is logged (Event Viewer) and recorded for the inventory (agent folder \tool-runs, sent by the agent);
///  - file deletion never follows a link and never leaves the folder it cleans (<see cref="SafeDelete"/>).
/// The same ids are in the inventory (includes/windows_agent.php, WA_TOOLS) and the app.
/// </summary>
public sealed partial class Tools(ILogger<Tools> log, EngineHost engine)
{
    /// <summary>Each tool, and how often it may run on this PC (for anyone).</summary>
    private static readonly Dictionary<string, TimeSpan> Every = new()
    {
        ["temp"] = TimeSpan.FromMinutes(10),
        ["dns"] = TimeSpan.FromSeconds(30),
        ["network"] = TimeSpan.FromMinutes(2),
        ["spooler"] = TimeSpan.FromMinutes(1),
        ["printjobs"] = TimeSpan.FromMinutes(1),
        ["time"] = TimeSpan.FromMinutes(1),
        ["winupdate"] = TimeSpan.FromHours(1),
        ["gpupdate"] = TimeSpan.FromMinutes(5),
        ["audio"] = TimeSpan.FromMinutes(1),
    };

    private readonly ConcurrentDictionary<string, JsonObject> _last = new();
    private readonly ConcurrentDictionary<string, DateTime> _started = new();
    private int _busy;

    /// <summary>The tools IT switched on for this PC (from the signed app-info.json).</summary>
    public List<string> Enabled()
    {
        var list = new List<string>();
        if (engine.AppInfo()["info"] is JsonObject info && info["tools"] is JsonArray a)
        {
            foreach (var n in a)
            {
                if (n is JsonValue v && v.TryGetValue(out string? id) && id is not null && Every.ContainsKey(id) && !list.Contains(id)) list.Add(id);
            }
        }
        return list;
    }

    /// <summary>The last run of each tool since the service started: {id: {state, message, at, freed?}}.</summary>
    public JsonObject State()
    {
        var o = new JsonObject();
        foreach (var kv in _last) o[kv.Key] = kv.Value.DeepClone();
        return o;
    }

    public JsonObject Start(string id, Caller who)
    {
        if (!Every.TryGetValue(id, out var every)) return Fail("There is no such tool.");
        if (!Enabled().Contains(id)) return Fail("Your IT team has not switched this tool on for this PC.");
        if (engine.Agent is null) return Fail("The agent is not installed on this PC yet.");
        if (_started.TryGetValue(id, out var t) && DateTime.UtcNow - t < every)
            return Fail("This ran a moment ago. Please wait a few minutes before running it again.");
        if (Interlocked.CompareExchange(ref _busy, 1, 0) != 0) return Fail("Another tool is still running. Please wait until it is done.");
        _started[id] = DateTime.UtcNow;
        _last[id] = new JsonObject { ["state"] = "running", ["at"] = DateTime.Now.ToString("s") };
        _ = Task.Run(() => Run(id, who));
        return new JsonObject { ["ok"] = true, ["message"] = "Started." };
    }

    private static JsonObject Fail(string m) => new() { ["ok"] = false, ["error"] = m };

    private void Run(string id, Caller who)
    {
        var sw = Stopwatch.StartNew();
        bool ok;
        string msg;
        long? freed = null;
        try
        {
            (ok, msg, freed) = id switch
            {
                "temp" => FreeSpace(who),
                "dns" => Flush(),
                "network" => ResetNetwork(),
                "spooler" => RestartPrinting(),
                "printjobs" => ClearPrintJobs(),
                "time" => SyncTime(),
                "winupdate" => RepairWindowsUpdate(),
                "gpupdate" => GroupPolicy(),
                "audio" => RestartAudio(),
                _ => (false, "There is no such tool.", (long?)null),
            };
        }
        catch (Exception e)
        {
            ok = false;
            msg = "It stopped with an error: " + e.Message;
            log.LogWarning(e, "tool {Tool} failed", id);
        }
        var last = new JsonObject { ["state"] = ok ? "ok" : "failed", ["message"] = msg, ["at"] = DateTime.Now.ToString("s") };
        if (freed is not null) last["freed"] = freed.Value;
        _last[id] = last;
        Interlocked.Exchange(ref _busy, 0);
        log.LogInformation("tool {Tool} run by {User}: {Result} - {Message} ({Seconds:N0} s)", id, who.Name, ok ? "ok" : "failed", msg, sw.Elapsed.TotalSeconds);
        Record(id, who, ok, msg, freed);
    }

    /// <summary>One small file per run in the agent's folder; the agent sends it with its check-in.</summary>
    private void Record(string id, Caller who, bool ok, string msg, long? freed)
    {
        try
        {
            var agent = engine.Agent;
            if (agent is null) return;
            var dir = new DirectoryInfo(Path.Combine(agent.Dir, "tool-runs"));
            if (dir.Exists && dir.Attributes.HasFlag(FileAttributes.ReparsePoint)) return;
            if (!dir.Exists) dir.Create();     // inherits the agent folder's access (SYSTEM / administrators)
            if (dir.EnumerateFiles("*.json").Take(501).Count() > 500) return;    // the agent has not sent them for a long time
            var key = Guid.NewGuid().ToString("N");
            var o = new JsonObject
            {
                ["key"] = key, ["tool"] = id, ["by"] = who.Name, ["at"] = DateTimeOffset.Now.ToString("o"),
                ["result"] = ok ? "ok" : "failed", ["detail"] = msg.Length > 250 ? msg[..250] : msg,
            };
            if (freed is not null) o["freed"] = freed.Value;
            var file = Path.Combine(dir.FullName, DateTime.UtcNow.ToString("yyyyMMddHHmmssfff") + "-" + key[..8] + ".json");
            File.WriteAllText(file + ".tmp", o.ToJsonString());
            File.Move(file + ".tmp", file);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { log.LogWarning(e, "tool run not recorded"); }
    }

    // ── the tools ────────────────────────────────────────────────────────────────────────────────

    private static string Windir => Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    /// <summary>Temporary files more than a day old: the caller's own, Windows' and old Windows Update downloads.</summary>
    private (bool, string, long?) FreeSpace(Caller who)
    {
        var roots = new List<string> { Path.Combine(Windir, "Temp"), Path.Combine(Windir, "SoftwareDistribution", "Download") };
        var profile = ProfilePath(who.Sid);
        if (profile is not null) roots.Insert(0, Path.Combine(profile, "AppData", "Local", "Temp"));
        int files = 0;
        long bytes = 0;
        foreach (var r in roots)
        {
            var (f, b) = SafeDelete.CleanTree(r, TimeSpan.FromDays(1));
            files += f;
            bytes += b;
        }
        return (true, Size(bytes) + " freed (" + files.ToString("N0") + " files). Files in use or less than a day old were left.", bytes);
    }

    private static (bool, string, long?) Flush()
    {
        var (code, _) = RunExe("ipconfig.exe", "/flushdns", 30);
        return code == 0 ? (true, "The DNS cache was cleared.", null) : (false, "Windows could not clear the DNS cache (code " + code + ").", null);
    }

    private static (bool, string, long?) ResetNetwork()
    {
        RunExe("ipconfig.exe", "/release", 60);
        var (renew, _) = RunExe("ipconfig.exe", "/renew", 90);
        RunExe("ipconfig.exe", "/flushdns", 30);
        RunExe("ipconfig.exe", "/registerdns", 30);
        return renew == 0
            ? (true, "The network connection was reset. If it still does not work, restart the PC.", null)
            : (true, "Done, but not every connection got a new address (one may be unplugged or switched off). If the network still does not work, restart the PC.", null);
    }

    private static (bool, string, long?) RestartPrinting()
    {
        StopService("Spooler");
        StartService("Spooler");
        return (true, "Printing was restarted.", null);
    }

    private static (bool, string, long?) ClearPrintJobs()
    {
        StopService("Spooler");
        int jobs = 0;
        try
        {
            var dir = Path.Combine(Environment.SystemDirectory, "spool", "PRINTERS");
            jobs = SafeDelete.Count(dir, "*.SPL");
            SafeDelete.CleanTree(dir, TimeSpan.Zero);
        }
        finally { StartService("Spooler"); }
        return (true, (jobs == 1 ? "1 print job was" : jobs + " print jobs were") + " cleared, and printing was restarted.", null);
    }

    private static (bool, string, long?) SyncTime()
    {
        using (var sc = new ServiceController("W32Time"))
        {
            if (sc.StartType == ServiceStartMode.Disabled) return (false, "The Windows Time service is switched off on this PC.", null);
        }
        StartService("W32Time");
        var (code, _) = RunExe("w32tm.exe", "/resync /force", 60);
        return code == 0 ? (true, "The clock was set from the time server.", null)
                         : (false, "The time server did not answer. Check the network connection and try again later.", null);
    }

    /// <summary>The usual Windows Update repair: its services stopped, its download folders set aside, started again.</summary>
    private static (bool, string, long?) RepairWindowsUpdate()
    {
        string[] services = ["wuauserv", "bits", "cryptsvc"];
        var moved = new List<string>();
        var failed = new List<string>();
        foreach (var s in services) StopService(s, 120);
        try
        {
            foreach (var d in new[] { Path.Combine(Windir, "SoftwareDistribution"), Path.Combine(Environment.SystemDirectory, "catroot2") })
            {
                var old = d + ".old";
                if (Directory.Exists(old))
                {
                    SafeDelete.CleanTree(old, TimeSpan.Zero);
                    SafeDelete.RemoveEmpty(old);
                }
                if (!Directory.Exists(d) || new DirectoryInfo(d).Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;
                try { Directory.Move(d, old); moved.Add(Path.GetFileName(d)); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { failed.Add(Path.GetFileName(d)); }
            }
        }
        finally
        {
            foreach (var s in Enumerable.Reverse(services)) { try { StartService(s, 120); } catch (InvalidOperationException) { } catch (System.ServiceProcess.TimeoutException) { } }
        }
        if (failed.Count > 0) return (false, "Windows Update was restarted, but " + string.Join(" and ", failed) + " was in use and could not be reset. Restart the PC and try again.", null);
        return (true, "Windows Update was reset. Restart the PC, then check for updates again.", null);
    }

    private static (bool, string, long?) GroupPolicy()
    {
        var (code, _) = RunExe("gpupdate.exe", "/target:computer /force", 180);
        return code == 0 ? (true, "Group Policy was applied.", null)
                         : (false, "Windows could not apply Group Policy now (code " + code + "). On a PC outside the office network this is normal.", null);
    }

    private static (bool, string, long?) RestartAudio()
    {
        StopService("Audiosrv");
        StopService("AudioEndpointBuilder");
        StartService("AudioEndpointBuilder");
        StartService("Audiosrv");
        return (true, "Sound was restarted.", null);
    }

    // ── helpers ──────────────────────────────────────────────────────────────────────────────────

    [GeneratedRegex(@"^S-1-(5-21|12-1)-\d+(-\d+)*$")]
    private static partial Regex UserSid();

    /// <summary>The caller's profile folder, from Windows' own list (never from the app).</summary>
    private static string? ProfilePath(string sid)
    {
        if (!UserSid().IsMatch(sid)) return null;
        using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid);
        return k?.GetValue("ProfileImagePath") is string p && Path.IsPathFullyQualified(p) ? p : null;
    }

    private static void StopService(string name, int seconds = 60)
    {
        using var sc = new ServiceController(name);
        sc.Refresh();
        if (sc.Status == ServiceControllerStatus.Stopped) return;
        if (sc.Status != ServiceControllerStatus.StopPending) sc.Stop();
        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(seconds));
    }

    private static void StartService(string name, int seconds = 60)
    {
        using var sc = new ServiceController(name);
        sc.Refresh();
        if (sc.Status == ServiceControllerStatus.Running) return;
        if (sc.Status != ServiceControllerStatus.StartPending) sc.Start();
        sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(seconds));
    }

    /// <summary>A program from System32 with fixed arguments; its exit code (-1 = did not finish in time).</summary>
    private static (int code, string output) RunExe(string exe, string args, int seconds)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, exe), args)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            WorkingDirectory = Environment.SystemDirectory,
        };
        using var p = Process.Start(psi)!;
        var outTask = p.StandardOutput.ReadToEndAsync();
        var errTask = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(seconds * 1000))
        {
            try { p.Kill(true); } catch (InvalidOperationException) { }
            return (-1, "");
        }
        return (p.ExitCode, outTask.Result + errTask.Result);
    }

    private static string Size(long b) =>
        b >= 1L << 30 ? (b / (double)(1L << 30)).ToString("0.0") + " GB" : b >= 1L << 20 ? (b >> 20).ToString("N0") + " MB" : (b >> 10).ToString("N0") + " KB";
}
