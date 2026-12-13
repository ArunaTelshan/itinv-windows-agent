using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ItInv.Agent.Service;

/// <summary>
/// Looks after the PowerShell engine:
///  1. takes the installer's server address and enrolment token out of the registry into the service's own
///     folder (SYSTEM / administrators only), so they don't stay readable by every user;
///  2. finds the installed agent - or, when there is none, installs it with the engine template's -Setup
///     (it fetches the current publisher-signed agent from the server and checks it itself);
///  3. runs "sync now" for the desktop app.
/// The regular work (check-ins, live channel, web filter guard) is run by <see cref="Supervisor"/>, with the agent's
/// own scheduled tasks as the fallback.
/// </summary>
public sealed partial class EngineHost(ILogger<EngineHost> log) : BackgroundService
{
    private static readonly TimeSpan[] Backoff = [TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(15), TimeSpan.FromHours(1), TimeSpan.FromHours(6)];
    private readonly object _gate = new();
    private readonly SemaphoreSlim _wake = new(0, 1);
    private DateTime _nextSetup = DateTime.MinValue;
    private DateTime _lastSync = DateTime.MinValue;
    private bool _again;
    private int _fails;
    private bool _syncing;

    public string State { get; private set; } = "starting";
    public string? LastError { get; private set; }
    public DateTime? LastSetup { get; private set; }
    public DateTime? LastSync { get; private set; }
    public string? LastSyncResult { get; private set; }
    public Engine.Installed? Agent { get; private set; }
    /// <summary>What the <see cref="Supervisor"/> runs now (check-ins, live channel, web filter guard).</summary>
    public JsonObject? SupervisorStatus { get; set; }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try { Paths.EnsureDataDir(); }
        catch (Exception e) { log.LogError(e, "Could not prepare {Dir}", Paths.DataDir); }
        while (!ct.IsCancellationRequested)
        {
            try { await Tick(ct); }
            catch (OperationCanceledException) { break; }
            catch (Exception e) { log.LogError(e, "Engine check failed"); }
            try { await _wake.WaitAsync(TimeSpan.FromMinutes(5), ct); } catch (OperationCanceledException) { break; }
        }
    }

    private async Task Tick(CancellationToken ct)
    {
        TakeSetupFromRegistry();
        var found = Engine.Find();
        if (found is not null)
        {
            if (Agent?.Dir != found.Dir) log.LogInformation("Agent v{Version} found in {Dir}", found.Version, found.Dir);
            Agent = found;
            if (Engine.ReadString(Paths.AgentFile, "dir") != found.Dir)
                WriteJson(Paths.AgentFile, new JsonObject { ["dir"] = found.Dir, ["found"] = DateTime.Now.ToString("s") });
            State = "installed";
            return;
        }
        Agent = null;
        if (Engine.FindUntrusted() is string unsafeDir)
        {
            // never run it, and never install a second agent next to it
            if (State != "agent-not-trusted") log.LogWarning("The agent in {Dir} can be changed by accounts other than SYSTEM and administrators, so it is not run", unsafeDir);
            State = "agent-not-trusted";
            LastError = "The agent in " + unsafeDir + " can be changed by accounts other than SYSTEM and administrators, so this service won't run it. "
                + "Agent 1.50.1 and later repair this themselves within an hour; or reset the folder's permissions to SYSTEM and Administrators only.";
            return;
        }
        if (State == "agent-not-trusted") LastError = null;
        if (!File.Exists(Paths.SetupFile)) { State = "not-configured"; return; }
        if (!File.Exists(Paths.EngineTemplate)) { State = "failed"; LastError = "The engine is missing from the installation folder; repair the installation."; return; }
        if (DateTime.UtcNow < _nextSetup) return;

        State = "installing";
        LastSetup = DateTime.Now;
        log.LogInformation("No agent installed: running the setup");
        var r = await Engine.RunAsync(Paths.EngineTemplate, ["-Setup", Paths.SetupFile, "-Quiet", "-NoPause"], TimeSpan.FromMinutes(15), ct);
        bool ok = r.ExitCode == 0 && Engine.ReadString(Paths.SetupResult, "dir") is string d && Engine.IsAgentDir(d);
        if (ok)
        {
            _fails = 0;
            LastError = null;
            Agent = Engine.Find();
            State = Agent is null ? "failed" : "installed";
            log.LogInformation("Setup finished: agent v{Version} in {Dir}", Agent?.Version, Agent?.Dir);
        }
        else
        {
            LastError = r.TimedOut ? "The setup did not finish in 15 minutes." : LastLogError() ?? LastLine(r.Output) ?? ("The setup ended with exit code " + r.ExitCode + ".");
            _nextSetup = DateTime.UtcNow + Backoff[Math.Min(_fails, Backoff.Length - 1)];
            _fails++;
            State = "failed";
            log.LogWarning("Setup failed (try {Try}, next at {Next:t}): {Error}", _fails, _nextSetup.ToLocalTime(), LastError);
        }
    }

    /// <summary>
    /// The installer writes SERVERURL / ENROLLTOKEN to HKLM (readable by users), so they are moved at once into
    /// setup.json in the service's own folder and deleted from the registry. A new install or repair that passes
    /// new values replaces the old ones.
    /// </summary>
    private void TakeSetupFromRegistry()
    {
        using var key = Registry.LocalMachine.OpenSubKey(Paths.SetupRegKey, writable: false);
        if (key is null) return;
        var servers = ServerList(key.GetValue("ServerUrl") as string);
        var token = (key.GetValue("EnrollToken") as string)?.Trim() ?? "";
        if (servers.Count > 0 || token != "")
        {
            // a value not given now is kept from the earlier setup
            var old = File.Exists(Paths.SetupFile) ? JsonNode.Parse(File.ReadAllText(Paths.SetupFile)) as JsonObject : null;
            var list = new JsonArray();
            foreach (var s in servers.Count > 0 ? servers : (old?["servers"] as JsonArray ?? []).Select(n => n?.GetValue<string>() ?? "").Where(x => x != "").ToList()) list.Add((JsonNode)s);
            WriteJson(Paths.SetupFile, new JsonObject
            {
                ["servers"] = list,
                ["enrol"] = token != "" ? token : old?["enrol"]?.GetValue<string>() ?? "",
                ["from"] = "installer",
                ["at"] = DateTime.Now.ToString("s"),
            });
            _nextSetup = DateTime.MinValue;
            _fails = 0;
            log.LogInformation("Took the installer's setup values ({Count} server address(es), enrolment token {Token})", list.Count, token != "" ? "given" : "kept");
        }
        try { Registry.LocalMachine.DeleteSubKeyTree(Paths.SetupRegKey, throwOnMissingSubKey: false); }
        catch (Exception e) { log.LogWarning(e, "Could not remove the installer's setup values from the registry"); }
    }

    [GeneratedRegex(@"^enr-\d{10}-[0-9a-f]{40}$")]
    private static partial Regex EnrolToken();

    /// <summary>
    /// The desktop app's "Connect this PC" (an elevated administrator, checked by the pipe server): on a PC without
    /// an agent, keep the server address(es) and enrolment token in setup.json and install the agent now.
    /// </summary>
    public (bool ok, string message) Configure(string serversRaw, string token, string by)
    {
        if (Agent is not null) return (false, "This PC is already connected to an inventory.");
        if (State == "agent-not-trusted") return (false, LastError ?? "The agent folder on this PC is not safe to run.");
        if (State == "installing") return (false, "The agent is being installed already. Please wait.");
        var servers = ServerList(serversRaw);
        if (servers.Count == 0) return (false, "Enter the server address, starting with https://.");
        if (!EnrolToken().IsMatch(token)) return (false, "Enter the enrolment token: it starts with enr- (copy it from the inventory's agent install page).");
        var list = new JsonArray();
        foreach (var x in servers) list.Add((JsonNode)x);
        lock (_gate)
        {
            WriteJson(Paths.SetupFile, new JsonObject
            {
                ["servers"] = list, ["enrol"] = token, ["from"] = "app", ["by"] = by, ["at"] = DateTime.Now.ToString("s"),
            });
            _nextSetup = DateTime.MinValue;
            _fails = 0;
            LastError = null;
        }
        log.LogInformation("{By} connected this PC to {Servers} from the desktop app", by, string.Join(", ", servers));
        Wake();
        return (true, "Connecting: the agent is being installed. This takes a minute or two.");
    }

    /// <summary>Run the next check now instead of in up to 5 minutes.</summary>
    private void Wake()
    {
        try { _wake.Release(); } catch (SemaphoreFullException) { }
    }

    /// <summary>
    /// What the desktop app shows: the service state and, from the installed agent, this PC's own record that the
    /// inventory sent (app-info.json, written by the agent from a block signed with this PC's key).
    /// </summary>
    public JsonObject AppInfo()
    {
        var o = new JsonObject { ["ok"] = true, ["state"] = State, ["error"] = LastError };
        var agent = Agent;
        if (agent is null) return o;
        try
        {
            var fi = new FileInfo(Path.Combine(agent.Dir, "app-info.json"));
            if (fi.Exists && !fi.Attributes.HasFlag(FileAttributes.ReparsePoint) && fi.Length <= 65536
                && JsonNode.Parse(File.ReadAllText(fi.FullName)) is JsonObject info)
            {
                o["info"] = info;
                o["updated"] = fi.LastWriteTime.ToString("s");
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException) { }
        return o;
    }

    [GeneratedRegex(@"[\s;,]+")]
    private static partial Regex Separators();

    /// <summary>Server addresses from the installer: http(s) URLs only, each ending with '/'.</summary>
    public static List<string> ServerList(string? raw)
    {
        var list = new List<string>();
        foreach (var part in Separators().Split(raw ?? ""))
        {
            if (!Uri.TryCreate(part, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttps && u.Scheme != Uri.UriSchemeHttp)) continue;
            if (!string.IsNullOrEmpty(u.UserInfo) || !string.IsNullOrEmpty(u.Query) || !string.IsNullOrEmpty(u.Fragment)) continue;
            var s = u.GetLeftPart(UriPartial.Path);
            if (!s.EndsWith('/')) s += "/";
            if (!list.Contains(s, StringComparer.OrdinalIgnoreCase)) list.Add(s);
        }
        return list;
    }

    /// <summary>
    /// "Sync now" from the desktop app: a check-in of the installed agent (the same as its "check in now" wake),
    /// at most once a minute for the whole PC. Returns a message for the person.
    /// </summary>
    public (bool ok, string message) Sync(bool force = false)
    {
        var agent = Agent;
        if (agent is null) return (false, State == "installing" ? "The agent is still being installed." : "The agent is not installed yet.");
        lock (_gate)
        {
            // a forced sync (a pause from the app) while one runs: one more right after it, so the change is seen
            if (_syncing) { if (force) _again = true; return (true, "A sync is already running."); }
            if (!force && DateTime.UtcNow - _lastSync < TimeSpan.FromMinutes(1)) return (false, "A sync ran less than a minute ago. Please wait a moment.");
            _syncing = true;
            _lastSync = DateTime.UtcNow;
        }
        LastSync = DateTime.Now;
        LastSyncResult = "running";
        _ = Task.Run(async () =>
        {
            try
            {
                var r = await Engine.RunAsync(agent.Script, ["-CheckIn", "-Wake", "-Quiet"], TimeSpan.FromMinutes(30), CancellationToken.None);
                LastSyncResult = r.ExitCode == 0 ? "ok" : r.TimedOut ? "timed out" : "failed (exit " + r.ExitCode + ")";
                log.LogInformation("Sync finished: {Result}", LastSyncResult);
            }
            catch (Exception e) { LastSyncResult = "failed"; log.LogWarning(e, "Sync failed"); }
            finally
            {
                bool again;
                lock (_gate) { _syncing = false; again = _again; _again = false; }
                if (again) Sync(force: true);
            }
        });
        return (true, "Sync started: the policies are checked with the server now.");
    }

    /// <summary>
    /// "Check for updates" from the app: a check-in that installs a newer pinned version at once (the agent sees
    /// update-now.flag, which only SYSTEM and administrators can write in its folder) and leaves the outcome in
    /// update-check.json, which <see cref="Status"/> passes on. A newer agent is taken at every check-in anyway.
    /// </summary>
    public (bool ok, string message) CheckForUpdates()
    {
        var agent = Agent;
        if (agent is null) return (false, State == "installing" ? "The agent is still being installed." : "The agent is not installed yet.");
        try { File.WriteAllText(Path.Combine(agent.Dir, "update-now.flag"), DateTime.Now.ToString("s")); }
        catch (Exception e) { log.LogWarning("update check: {Error}", e.Message); return (false, "The check could not be started."); }
        var (ok, message) = Sync(force: true);
        return ok ? (true, "Checking for updates…") : (false, message);
    }

    /// <summary>The last "Check for updates" outcome, written by the agent (small; only the known fields).</summary>
    private JsonObject? UpdateCheck()
    {
        try
        {
            var dir = Agent?.Dir;
            if (dir is null) return null;
            var f = Path.Combine(dir, "update-check.json");
            if (!File.Exists(f) || new FileInfo(f).Length > 4096) return null;
            if (JsonNode.Parse(File.ReadAllText(f)) is not JsonObject j) return null;
            var o = new JsonObject();
            foreach (var k in new[] { "at", "agent", "service", "target", "state", "note" })
                o[k] = j[k] is JsonValue v && v.TryGetValue(out string? s) ? (s.Length > 300 ? s[..300] : s) : "";
            return o;
        }
        catch (Exception) { return null; }
    }

    public JsonObject Status() => new()
    {
        ["updateCheck"] = UpdateCheck(),
        ["state"] = State,
        ["agentDir"] = Agent?.Dir,
        ["agentVersion"] = Agent?.Version,
        ["engineTemplate"] = File.Exists(Paths.EngineTemplate),
        ["lastError"] = LastError,
        ["lastSetup"] = LastSetup?.ToString("s"),
        ["lastSync"] = LastSync?.ToString("s"),
        ["lastSyncResult"] = LastSyncResult,
        ["supervisor"] = SupervisorStatus?.DeepClone(),
    };

    /// <summary>The setup's last ERROR line from its log (logs\agent.log next to setup.json), without the time stamp.</summary>
    private static string? LastLogError()
    {
        try
        {
            var f = Path.Combine(Paths.DataDir, "logs", "agent.log");
            if (!File.Exists(f)) return null;
            var line = File.ReadLines(f).LastOrDefault(l => l.Contains(" ERROR ", StringComparison.Ordinal));
            if (line is null) return null;
            int i = line.IndexOf(" ERROR ", StringComparison.Ordinal);
            return line[(i + 7)..].Trim();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    private static string? LastLine(string output) =>
        output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault();

    private static void WriteJson(string file, JsonObject value)
    {
        var tmp = file + ".tmp";
        File.WriteAllText(tmp, value.ToJsonString());
        File.Move(tmp, file, overwrite: true);
    }
}
