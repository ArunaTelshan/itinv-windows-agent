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
        ["sfc"] = TimeSpan.FromHours(1),
        ["chkdsk"] = TimeSpan.FromHours(1),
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
        // a disk check set before a restart: its result (read in the background, once a minute at most)
        if (DateTime.UtcNow - _diskChecked >= TimeSpan.FromMinutes(1))
        {
            _diskChecked = DateTime.UtcNow;
            _ = Task.Run(() => { try { CheckDiskResult(); } catch (Exception e) { log.LogWarning(e, "chkdsk result"); } });
        }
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
                "sfc" => RepairWindowsFiles(),
                "chkdsk" => ScheduleDiskCheck(who),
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

    /// <summary>System File Checker (sfc /scannow): Windows' own files checked and repaired from its store.</summary>
    private static (bool, string, long?) RepairWindowsFiles()
    {
        var (code, output) = RunExe("sfc.exe", "/scannow", 3600, unicode: true);
        if (code == -1) return (false, "The check did not finish within an hour and was stopped. Restart the PC and try again.", null);
        var t = Regex.Replace(output, @"\s+", " ");
        if (t.Contains("did not find any integrity violations", StringComparison.OrdinalIgnoreCase))
            return (true, "Windows checked its system files: none is damaged.", null);
        if (t.Contains("successfully repaired", StringComparison.OrdinalIgnoreCase))
            return (true, "Windows found damaged system files and repaired them. Restart the PC to finish.", null);
        if (t.Contains("unable to fix some", StringComparison.OrdinalIgnoreCase))
            return (false, "Windows found damaged system files but could not repair some. Ask IT: the details are in Windows\\Logs\\CBS\\CBS.log.", null);
        if (t.Contains("repair pending", StringComparison.OrdinalIgnoreCase))
            return (false, "A repair is waiting for a restart. Restart the PC, then run this again.", null);
        if (t.Contains("could not perform the requested operation", StringComparison.OrdinalIgnoreCase))
            return (false, "Windows could not run the check now. Restart the PC and try again.", null);
        var last = output.Split('\n').Select(l => l.Trim()).LastOrDefault(l => l.Length > 0) ?? "";
        return (code == 0, (code == 0 ? "The check finished. " : "The check stopped (code " + code + "). ") + (last.Length > 160 ? last[..160] : last), null);
    }

    // ── Check the disk (chkdsk /x /f /r): the Windows drive is in use, so Windows checks it at the next restart,
    //    before it starts. The result is in the Application log (Wininit, event 1001); the service reads it after
    //    the restart and shows it like any other result (and records it for the inventory). ──

    private string PendingFile => Path.Combine(engine.Agent?.Dir ?? Path.GetTempPath(), "tool-chkdsk-pending.json");
    private DateTime _diskChecked = DateTime.MinValue;

    private (bool, string, long?) ScheduleDiskCheck(Caller who)
    {
        var drive = (Path.GetPathRoot(Windir) ?? "C:\\").TrimEnd('\\');
        // chkdsk asks whether to force a dismount and then whether to check at the next restart: yes to both
        var (code, output) = RunExe("chkdsk.exe", drive + " /x /f /r", 120, input: "Y\r\nY\r\n");
        var t = Regex.Replace(output, @"\s+", " ");
        if (!t.Contains("next time the system restarts", StringComparison.OrdinalIgnoreCase) && code != 0)
            return (false, "Windows could not set the disk check (code " + code + ").", null);
        try
        {
            var o = new JsonObject { ["at"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), ["by"] = who.Name, ["sid"] = who.Sid, ["drive"] = drive };
            File.WriteAllText(PendingFile, o.ToJsonString());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { log.LogWarning(e, "chkdsk: could not keep the pending check"); }
        return (true, "The disk check of " + drive + " is set for the next restart. Restart when you can: it runs before Windows starts and can take an hour or more on a large disk. Do not switch the PC off while it runs. The result shows here afterwards.", null);
    }

    /// <summary>After the restart: the result of a disk check this service set, from Windows' log (once a minute at most).</summary>
    private void CheckDiskResult()
    {
        JsonObject? p;
        try { p = File.Exists(PendingFile) ? JsonNode.Parse(File.ReadAllText(PendingFile)) as JsonObject : null; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { p = null; }
        if (p is null) return;
        long at = p["at"] is JsonValue v && v.TryGetValue(out long l) ? l : 0;
        static string Str(JsonNode? n) => n is JsonValue x && x.TryGetValue(out string? s) ? s ?? "" : "";
        var who = new Caller(Str(p["sid"]), Str(p["by"]), false, 0, 0, null, "");
        var boot = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - Environment.TickCount64 / 1000;
        if (boot < at)
        {
            // not restarted yet
            _last.TryAdd("chkdsk", new JsonObject { ["state"] = "ok", ["message"] = "The disk check is set for the next restart.", ["at"] = DateTimeOffset.FromUnixTimeSeconds(at).LocalDateTime.ToString("s") });
            return;
        }
        var since = DateTimeOffset.FromUnixTimeSeconds(at).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.000Z");
        var (code, text) = RunExe("wevtutil.exe", "qe Application /q:\"*[System[Provider[@Name='Wininit'] and (EventID=1001) and TimeCreated[@SystemTime>='" + since + "']]]\" /f:text /c:1 /rd:true", 30);
        bool ok;
        string msg;
        if (code == 0 && text.Contains("Chkdsk", StringComparison.OrdinalIgnoreCase))
        {
            (ok, msg) = DiskSummary(text);
        }
        else if (Environment.TickCount64 < 15 * 60 * 1000) return;     // Windows may still be writing it
        else { ok = false; msg = "The disk check did not run at the restart (a key may have been pressed to skip it). Run it again if needed."; }
        try { File.Delete(PendingFile); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        _last["chkdsk"] = new JsonObject { ["state"] = ok ? "ok" : "failed", ["message"] = msg, ["at"] = DateTime.Now.ToString("s") };
        log.LogInformation("tool chkdsk result for {User}: {Message}", who.Name, msg);
        Record("chkdsk", who, ok, msg, null);
    }

    [GeneratedRegex(@"([\d,.]+) KB in bad sectors", RegexOptions.IgnoreCase)]
    private static partial Regex BadSectors();

    /// <summary>The disk check's result in plain words, from its report in the log.</summary>
    private static (bool, string) DiskSummary(string report)
    {
        var t = Regex.Replace(report, @"\s+", " ");
        long bad = 0;
        var m = BadSectors().Match(t);
        if (m.Success) long.TryParse(m.Groups[1].Value.Replace(",", "").Replace(".", ""), out bad);
        string head = t.Contains("found no problems", StringComparison.OrdinalIgnoreCase) ? "The disk check found no problems."
            : t.Contains("made corrections", StringComparison.OrdinalIgnoreCase) || t.Contains("fixed", StringComparison.OrdinalIgnoreCase) ? "The disk check found file system errors and fixed them."
            : t.Contains("unable", StringComparison.OrdinalIgnoreCase) || t.Contains("cannot", StringComparison.OrdinalIgnoreCase) ? "The disk check found problems it could not fix. Ask IT."
            : "The disk check ran.";
        if (bad > 0) return (false, head + " The disk has " + bad.ToString("N0") + " KB in bad sectors: it may be failing. Back up your files and ask IT to replace it.");
        return (!head.Contains("could not", StringComparison.Ordinal), head);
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
    private static (int code, string output) RunExe(string exe, string args, int seconds, bool unicode = false, string? input = null)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, exe), args)
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            RedirectStandardInput = input is not null, WorkingDirectory = Environment.SystemDirectory,
        };
        // sfc writes UTF-16 when its output is redirected
        if (unicode) { psi.StandardOutputEncoding = System.Text.Encoding.Unicode; psi.StandardErrorEncoding = System.Text.Encoding.Unicode; }
        using var p = Process.Start(psi)!;
        if (input is not null) { try { p.StandardInput.Write(input); p.StandardInput.Close(); } catch (IOException) { } }
        var outTask = p.StandardOutput.ReadToEndAsync();
        var errTask = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(seconds * 1000))
        {
            try { p.Kill(true); } catch (InvalidOperationException) { }
            return (-1, "");
        }
        return (p.ExitCode, (outTask.Result + errTask.Result).Replace("\0", ""));
    }

    private static string Size(long b) =>
        b >= 1L << 30 ? (b / (double)(1L << 30)).ToString("0.0") + " GB" : b >= 1L << 20 ? (b >> 20).ToString("N0") + " MB" : (b >> 10).ToString("N0") + " KB";
}
