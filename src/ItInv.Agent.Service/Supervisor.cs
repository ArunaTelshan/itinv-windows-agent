using System.Diagnostics;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace ItInv.Agent.Service;

/// <summary>
/// Runs the engine's regular work, which the agent's scheduled tasks did on their own before:
///  - the check-in on its interval (agent 1.52.0 and later; the task's own run steps aside while this service
///    writes its heartbeat, and takes over again by itself when the service stops or dies);
///  - the live channel and the web filter guard, as long-running children, started again when they end.
/// The scheduled tasks stay as the fallback. What runs follows the agent's own tasks: a part whose task is not
/// there, or is switched off (for example by the emergency kit), is not run by this service either. Each long
/// part holds a named mutex, so it never runs twice, whoever started it.
/// </summary>
public sealed partial class Supervisor(ILogger<Supervisor> log, EngineHost engine) : BackgroundService
{
    private static readonly Version CheckInsFrom = new(1, 52, 0);
    private static readonly TimeSpan CheckInEvery = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan[] Backoff = [TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(2), TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(10)];

    private sealed class Child(string name, string arg, string mutex, string taskSuffix)
    {
        public string Name { get; } = name;
        public string Arg { get; } = arg;
        public string Mutex { get; } = mutex;
        public string TaskSuffix { get; } = taskSuffix;
        public Process? Proc;
        public DateTime NextTry = DateTime.MinValue;
        public int Fails;
        public int Starts;
        public string State = "off";
    }

    private readonly Child[] _children =
    [
        new("live", "-Listen", @"Global\it-inventory-agent-live", " - live"),
        new("web", "-WebGuard", @"Global\it-inventory-agent-web", " - web filter"),
    ];

    private DateTime _nextCheckIn = DateTime.UtcNow + TimeSpan.FromMinutes(2);   // after start-up settles
    private Task? _checkIn;
    private string? _heartbeatDir;
    private string _checkInState = "off";
    private DateTime? _lastCheckIn;
    private string? _lastCheckInResult;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { Tick(); }
            catch (Exception e) { log.LogError(e, "Supervisor check failed"); }
            try { await Task.Delay(TimeSpan.FromSeconds(30), ct); } catch (OperationCanceledException) { break; }
        }
    }

    public override async Task StopAsync(CancellationToken ct)
    {
        // the scheduled task takes the check-ins over at once; the long children keep running (the web filter
        // must not stop because the service did) and the tasks look after them from now
        DeleteHeartbeat();
        await base.StopAsync(ct);
    }

    private void Tick()
    {
        var agent = engine.Agent;
        var task = agent is null ? null : TaskName(agent.Dir);
        if (agent is null || task is null)
        {
            DeleteHeartbeat();
            _checkInState = "off";
            foreach (var c in _children) c.State = "off";
            Publish();
            return;
        }

        // the check-ins: only an agent that knows -Service, and only while its own check-in task is on
        var ver = Version.TryParse(agent.Version ?? "", out var v) ? v : null;
        bool checkIns = ver is not null && ver >= CheckInsFrom && TaskOn(task + " - check-in");
        if (checkIns)
        {
            WriteHeartbeat(agent.Dir);
            _checkInState = _checkIn is { IsCompleted: false } ? "running" : "on";
            if (DateTime.UtcNow >= _nextCheckIn && (_checkIn is null || _checkIn.IsCompleted))
            {
                _nextCheckIn = DateTime.UtcNow + CheckInEvery;
                _checkIn = RunCheckIn(agent);
            }
        }
        else
        {
            DeleteHeartbeat();
            _checkInState = ver is not null && ver < CheckInsFrom ? "agent too old (the scheduled task runs them)" : "off (its task is off)";
        }

        foreach (var c in _children) Supervise(c, agent, task);
        Publish();
    }

    private async Task RunCheckIn(Engine.Installed agent)
    {
        _lastCheckIn = DateTime.Now;
        try
        {
            var r = await Engine.RunAsync(agent.Script, ["-CheckIn", "-Quiet", "-Service"], TimeSpan.FromMinutes(30), CancellationToken.None);
            _lastCheckInResult = r.ExitCode == 0 ? "ok" : r.TimedOut ? "timed out" : "failed (exit " + r.ExitCode + ")";
            if (r.ExitCode != 0) log.LogWarning("Check-in ended with {Result}", _lastCheckInResult);
        }
        catch (Exception e) { _lastCheckInResult = "failed"; log.LogWarning(e, "Check-in could not run"); }
    }

    private void Supervise(Child c, Engine.Installed agent, string task)
    {
        var now = DateTime.UtcNow;
        if (c.Proc is not null && c.Proc.HasExited)
        {
            var ran = c.Proc.ExitTime.ToUniversalTime() - c.Proc.StartTime.ToUniversalTime();
            // ended quickly (nothing to do, or something wrong): wait longer each time; after a good run, at once
            if (ran < TimeSpan.FromMinutes(2)) c.Fails++; else c.Fails = 0;
            c.NextTry = c.Fails == 0 ? now : now + Backoff[Math.Min(c.Fails - 1, Backoff.Length - 1)];
            c.Proc.Dispose();
            c.Proc = null;
        }
        if (!TaskOn(task + c.TaskSuffix)) { c.State = "off"; return; }
        if (MutexHeld(c.Mutex)) { c.State = "running"; return; }
        if (c.Proc is not null) { c.State = "starting"; return; }
        if (now < c.NextTry) { c.State = "waiting"; return; }
        try
        {
            c.Proc = Engine.Start(agent.Script, [c.Arg, "-Quiet"]);
            c.Starts++;
            c.State = "starting";
            if (c.Starts == 1 || c.Fails > 0) log.LogInformation("Started the {Part} part of the agent (start {N})", c.Name, c.Starts);
        }
        catch (Exception e)
        {
            c.Fails++;
            c.NextTry = now + Backoff[Math.Min(c.Fails - 1, Backoff.Length - 1)];
            log.LogWarning(e, "Could not start the {Part} part of the agent", c.Name);
        }
    }

    private void Publish()
    {
        var parts = new JsonObject();
        foreach (var c in _children) parts[c.Name] = c.State;
        engine.SupervisorStatus = new JsonObject
        {
            ["checkIns"] = _checkInState,
            ["lastCheckIn"] = _lastCheckIn?.ToString("s"),
            ["lastCheckInResult"] = _lastCheckInResult,
            ["parts"] = parts,
        };
    }

    // ── the agent's own scheduled tasks ──

    [GeneratedRegex(@"^[\w .()-]{1,100}$")]
    private static partial Regex SafeTaskName();

    /// <summary>The agent's task name (task.txt in its folder), or null when missing or odd.</summary>
    private static string? TaskName(string agentDir)
    {
        try
        {
            var name = File.ReadLines(Path.Combine(agentDir, "task.txt")).FirstOrDefault()?.Trim();
            return name is not null && SafeTaskName().IsMatch(name) && !name.Contains("..", StringComparison.Ordinal) ? name : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>A task in the root folder of Task Scheduler is there and switched on (its stored definition).</summary>
    private static bool TaskOn(string name)
    {
        try
        {
            var f = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Tasks", name);
            if (!File.Exists(f)) return false;
            var doc = XDocument.Load(f);
            var enabled = doc.Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "Settings")?.Elements().FirstOrDefault(e => e.Name.LocalName == "Enabled");
            return enabled is null || !string.Equals(enabled.Value.Trim(), "false", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Xml.XmlException) { return false; }
    }

    private static bool MutexHeld(string name)
    {
        try
        {
            if (!Mutex.TryOpenExisting(name, out var m)) return false;
            m.Dispose();
            return true;
        }
        catch (UnauthorizedAccessException) { return true; }   // it exists
    }

    // ── heartbeat: the agent's check-in task steps aside while this is fresh (agent 1.52.0) ──

    private void WriteHeartbeat(string agentDir)
    {
        try
        {
            var f = Path.Combine(agentDir, "service.json");
            var tmp = f + ".tmp";
            File.WriteAllText(tmp, new JsonObject
            {
                ["at"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                ["pid"] = Environment.ProcessId,
                ["version"] = typeof(Supervisor).Assembly.GetName().Version?.ToString(3),
                ["checkins"] = true,
            }.ToJsonString());
            File.Move(tmp, f, overwrite: true);
            _heartbeatDir = agentDir;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { log.LogWarning(e, "Could not write the heartbeat"); }
    }

    private void DeleteHeartbeat()
    {
        if (_heartbeatDir is null) return;
        try { File.Delete(Path.Combine(_heartbeatDir, "service.json")); _heartbeatDir = null; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }
}
