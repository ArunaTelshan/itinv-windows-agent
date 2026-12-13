using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ItInv.Agent.Service;

/// <summary>The caller, as Windows tells it: never taken from the request.</summary>
public sealed record Caller(string Sid, string Name, bool Admin, uint Pid, uint Session, string? Exe, string Check);

/// <summary>
/// Local named pipe for the desktop app. Security rules (each one tested on a real PC in P0):
///  - only interactive users may connect (NETWORK denied), remote clients are refused, and nobody but SYSTEM/admins
///    may create another instance of the pipe (FirstPipeInstance + no CreateNewInstance right), so it can't be squatted;
///  - the caller is identified by Windows: the account of the client process's token (pid from the pipe), cross-checked
///    with impersonation when the client allows it (a different real account is refused); a caller that can't be identified gets nothing;
///  - only fixed commands, one per connection, rate-limited per user, every call logged;
///  - "tool" runs one of the fixed self-service tools IT switched on (<see cref="Tools"/>), never anything else;
///  - "setup" (connect a PC that has no agent to an inventory server) only for an elevated administrator, and only
///    while no agent is installed: pointing the agent at another server would hand that server control of the PC.
/// </summary>
public sealed class PipeServer(ILogger<PipeServer> log, EngineHost engine, Tools tools, Details details, RemoteHost remote) : BackgroundService
{
    private readonly ConcurrentDictionary<string, DateTime> _lastTool = new();
    private static readonly string? OwnSid = WindowsIdentity.GetCurrent().User?.Value;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        bool first = true;
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream s;
            try { s = Create(first); first = false; }
            catch (Exception e)
            {
                // FirstPipeInstance fails when another process already owns the name: never serve next to it
                log.LogError(e, "Could not create the pipe (another process may own its name)");
                await Task.Delay(TimeSpan.FromSeconds(10), ct);
                continue;
            }
            try { await s.WaitForConnectionAsync(ct); }
            catch (OperationCanceledException) { await s.DisposeAsync(); break; }
            _ = Task.Run(() => Handle(s, ct), ct);
        }
    }

    private static NamedPipeServerStream Create(bool first)
    {
        var ps = new PipeSecurity();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        ps.SetOwner(system);   // the app checks this: a pipe made by anyone else is not ours
        ps.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        var opts = PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None);
        return NamedPipeServerStreamAcl.Create(Ipc.PipeName, PipeDirection.InOut, 8, PipeTransmissionMode.Byte, opts, 4096, 4096, ps);
    }

    private async Task Handle(NamedPipeServerStream s, CancellationToken stop)
    {
        await using var _ = s;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(stop);
        cts.CancelAfter(TimeSpan.FromSeconds(20));
        string cmd = "?";
        Caller? who = null;
        string? why = null;
        try
        {
            string? line = await Ipc.ReadLineAsync(s, cts.Token);
            JsonObject reply;
            if (line is null) reply = Fail("bad request");
            else
            {
                (who, why) = Identify(s);
                if (who is null) reply = Fail("caller not identified");
                else
                {
                    cmd = ReadCmd(line);
                    // the person's app waits here for the remote session's next change (long poll, up to 12 s)
                    reply = cmd == "rc-events" ? await remote.Events(who, int.TryParse(ReadString(line, "v", 10), out var v) ? v : -1) : Run(cmd, who, line);
                }
            }
            // the app reads hello / status / info every few seconds while it is open: only actions and refusals go to
            // Event Viewer, reads stay at Debug level (not written there)
            var level = cmd is "hello" or "status" or "info" or "whoami" or "rc-events" && who is not null ? LogLevel.Debug : LogLevel.Information;
            log.Log(level, "pipe: {Cmd} from {User} (pid {Pid}, session {Session}, {Exe}) {Why}", cmd, who?.Name ?? "unknown", who?.Pid, who?.Session, who?.Exe, why ?? who?.Check);
            if (s.IsConnected) await Ipc.WriteLineAsync(s, reply, cts.Token);
        }
        catch (IOException) { }   // the client went away
        catch (Exception e) { log.LogWarning(e, "pipe request failed"); }
    }

    private static JsonObject Fail(string error) => new() { ["ok"] = false, ["error"] = error };

    private static string ReadCmd(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            var c = doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("cmd", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            return Array.IndexOf(Ipc.Commands, c) >= 0 ? c : "unknown";
        }
        catch (JsonException) { return "unknown"; }
    }

    /// <summary>The "setup" request's server address(es) and enrolment token (strings only; checked by the engine host).</summary>
    private static (string servers, string token) ReadSetup(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            var r = doc.RootElement;
            string Get(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "").Trim() : "";
            return (Get("servers"), Get("token"));
        }
        catch (JsonException) { return ("", ""); }
    }

    /// <summary>The "tool" request's tool id (a short word; anything else matches no tool).</summary>
    private static string ReadId(string line) => ReadString(line, "id", 20);

    /// <summary>A short string field of a request ("" when missing or longer than max).</summary>
    private static string ReadString(string line, string name, int max)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            return doc.RootElement.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String && (v.GetString() ?? "").Length <= max ? v.GetString() ?? "" : "";
        }
        catch (JsonException) { return ""; }
    }

    /// <summary>Who is on the other end, from Windows: (caller, null) or (null, reason).</summary>
    private static (Caller?, string?) Identify(NamedPipeServerStream s)
    {
        IntPtr h = s.SafePipeHandle.DangerousGetHandle();
        if (PipeNative.IsRemoteClient(h)) return (null, "remote client");
        if (!PipeNative.GetNamedPipeClientProcessId(h, out uint pid)) return (null, "no client process id (" + Marshal.GetLastWin32Error() + ")");
        PipeNative.GetNamedPipeClientSessionId(h, out uint session);
        var user = PipeNative.ProcessUser(pid);
        if (user is null) return (null, "client process token not readable (" + Marshal.GetLastWin32Error() + ")");

        // cross-check with impersonation when the client allows identification; a different account = refuse
        string check;
        try
        {
            string? impSid = null;
            s.RunAsClient(() =>
            {
                using var id = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
                impSid = id.User?.Value;
            });
            if (impSid is null) check = "impersonation: no user";
            else if (impSid == user.Value.Sid) check = "impersonation: same account";
            else if (impSid == "S-1-5-7") check = "impersonation: client allows none (anonymous); identity from its process";
            else if (impSid == OwnSid) check = "impersonation: not in effect";   // the service's own token came back
            else return (null, "impersonated account differs from the client process");
        }
        catch (Exception e) { check = "impersonation not allowed by the client (" + e.GetType().Name + "); identity from its process"; }

        return (new Caller(user.Value.Sid, user.Value.Name, user.Value.Admin, pid, session, PipeNative.ProcessPath(pid), check), null);
    }

    private JsonObject Run(string cmd, Caller who, string line)
    {
        switch (cmd)
        {
            case "hello":
                return new JsonObject
                {
                    ["ok"] = true, ["service"] = Paths.ServiceName,
                    ["version"] = typeof(PipeServer).Assembly.GetName().Version?.ToString(3),
                    ["state"] = engine.State,
                };
            case "whoami":
                return new JsonObject
                {
                    ["ok"] = true,
                    ["caller"] = new JsonObject
                    {
                        ["Sid"] = who.Sid, ["Name"] = who.Name, ["Admin"] = who.Admin, ["Pid"] = who.Pid, ["Session"] = who.Session,
                        ["Exe"] = who.Exe, ["Check"] = who.Check,
                    },
                };
            case "status":
                var st = engine.Status();
                st["ok"] = true;
                st["serviceVersion"] = typeof(PipeServer).Assembly.GetName().Version?.ToString(3);
                st["tools"] = tools.State();
                st["remote"] = remote.Brief();
                return st;
            case "sync":
                if (!Allow(who, "sync", TimeSpan.FromSeconds(10))) return Fail("Please wait a few seconds before trying again.");
                var (ok, message) = engine.Sync();
                return new JsonObject { ["ok"] = ok, ["message"] = message };
            case "update":
                if (!Allow(who, "update", TimeSpan.FromSeconds(30))) return Fail("Please wait a moment before checking again.");
                var (uok, umessage) = engine.CheckForUpdates();
                return new JsonObject { ["ok"] = uok, ["message"] = umessage };
            case "info":
                return details.ForApp(engine.AppInfo());
            case "details":
                if (!Allow(who, "details", TimeSpan.FromSeconds(1))) return Fail("Please wait a moment before trying again.");
                return details.Get(ReadString(line, "pin", 16), who);
            case "pause":
                if (!Allow(who, "pause", TimeSpan.FromSeconds(2))) return Fail("Please wait a moment before trying again.");
                return details.Pause(ReadString(line, "area", 20), int.TryParse(ReadString(line, "minutes", 6), out var mins) ? mins : 0, ReadString(line, "code", 16), who);
            case "tool":
                if (!Allow(who, "tool", TimeSpan.FromSeconds(3))) return Fail("Please wait a few seconds before trying again.");
                return tools.Start(ReadId(line), who);
            case "setup":
                if (!who.Admin) return Fail("Only an administrator can connect this PC: open the app as administrator.");
                if (!Allow(who, "setup", TimeSpan.FromSeconds(10))) return Fail("Please wait a few seconds before trying again.");
                var (servers, token) = ReadSetup(line);
                var (sok, smsg) = engine.Configure(servers, token, who.Name);
                return new JsonObject { ["ok"] = sok, ["message"] = smsg };
            case "rc":
                // a remote support order from the inventory, passed on by the agent (SYSTEM); checked again in RemoteHost
                if (!RemoteHost.IsSystem(who)) return Fail("not allowed");
                return remote.Order(ReadString(line, "d", 8000), ReadString(line, "s", 64));
            case "rc-answer":
                return remote.Answer(who, ReadString(line, "sid", 32), ReadString(line, "allow", 5) == "yes");
            case "rc-stop":
                return remote.StopByPerson(who, ReadString(line, "sid", 32));
            case "rc-chat":
                if (!Allow(who, "rc-chat", TimeSpan.FromMilliseconds(300))) return Fail("Please wait a moment before sending again.");
                return remote.Chat(who, ReadString(line, "sid", 32), ReadString(line, "text", 2000));
            default:
                return Fail("unknown command");
        }
    }

    private bool Allow(Caller who, string tool, TimeSpan every)
    {
        var key = who.Sid + "|" + tool;
        var now = DateTime.UtcNow;
        if (_lastTool.TryGetValue(key, out var last) && now - last < every) return false;
        _lastTool[key] = now;
        return true;
    }
}
