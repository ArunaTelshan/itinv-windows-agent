using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ItInv.P0.Service;

/// <summary>The caller, as Windows tells it: never taken from the request.</summary>
public sealed record Caller(string Sid, string Name, uint Pid, uint Session, string? Exe, string Check);

/// <summary>
/// Local named pipe for the desktop app. Security rules being tested in P0:
///  - only interactive users may connect (NETWORK denied), remote clients are refused, and nobody but SYSTEM/admins
///    may create another instance of the pipe (FirstPipeInstance + no CreateNewInstance right), so it can't be squatted;
///  - the caller is identified by Windows: the account of the client process's token (pid from the pipe), cross-checked
///    with impersonation when the client allows it (a different real account is refused); a caller that can't be identified gets nothing;
///  - only fixed commands, one per connection, rate-limited per user, every call logged.
/// </summary>
public sealed class PipeServer(ILogger<PipeServer> log) : BackgroundService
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
                if (who is null) reply = Fail("caller not identified: " + why);   // P0: reason shown to help testing
                else
                {
                    cmd = ReadCmd(line);
                    reply = Run(cmd, who);
                }
            }
            log.LogInformation("pipe: {Cmd} from {User} (pid {Pid}, session {Session}, {Exe}) {Why}", cmd, who?.Name ?? "unknown", who?.Pid, who?.Session, who?.Exe, why ?? who?.Check);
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

        return (new Caller(user.Value.Sid, user.Value.Name, pid, session, PipeNative.ProcessPath(pid), check), null);
    }

    private JsonObject Run(string cmd, Caller who)
    {
        switch (cmd)
        {
            case "hello":
                return new JsonObject
                {
                    ["ok"] = true, ["service"] = "ItInvAgentP0",
                    ["version"] = typeof(PipeServer).Assembly.GetName().Version?.ToString(),
                    ["runsAs"] = WindowsIdentity.GetCurrent().Name,
                    ["memoryMb"] = Math.Round(Environment.WorkingSet / 1048576.0, 1),
                    ["time"] = DateTime.Now.ToString("s"),
                };
            case "whoami":
                return new JsonObject
                {
                    ["ok"] = true,
                    ["caller"] = new JsonObject
                    {
                        ["Sid"] = who.Sid, ["Name"] = who.Name, ["Pid"] = who.Pid, ["Session"] = who.Session,
                        ["Exe"] = who.Exe, ["Check"] = who.Check,
                    },
                };
            case "sync":
                // P0: not connected to any inventory server; this only proves the round trip
                return new JsonObject { ["ok"] = true, ["message"] = "Sync requested (P0 test: no server is connected)." };
            case "flushdns":
                if (!Allow(who, "flushdns", TimeSpan.FromSeconds(10))) return Fail("Please wait a few seconds before trying again.");
                bool done = DnsFlushResolverCache();
                return new JsonObject { ["ok"] = done, ["message"] = done ? "DNS cache cleared." : "Windows refused to clear the DNS cache." };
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

    [DllImport("dnsapi.dll")]
    private static extern bool DnsFlushResolverCache();
}
