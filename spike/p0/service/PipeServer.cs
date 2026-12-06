using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace ItInv.P0.Service;

/// <summary>The caller, as Windows tells it: never taken from the request.</summary>
public sealed record Caller(string Sid, string Name, uint Pid, uint Session, string? Exe, string Level);

/// <summary>
/// Local named pipe for the desktop app. Security rules being tested in P0:
///  - only interactive users may connect (NETWORK denied: no remote callers), and nobody but SYSTEM/admins may create
///    another instance of the pipe (FirstPipeInstance + no CreateNewInstance right), so it can't be squatted;
///  - the caller is identified from the pipe (impersonation at Identification level + client pid/session);
///    a caller that can't be identified gets nothing;
///  - only fixed commands, one per connection, rate-limited per user, every call logged.
/// </summary>
public sealed class PipeServer(ILogger<PipeServer> log) : BackgroundService
{
    private readonly ConcurrentDictionary<string, DateTime> _lastTool = new();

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
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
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
        try
        {
            string? line = await Ipc.ReadLineAsync(s, cts.Token);
            Caller? who = Identify(s);
            object reply;
            string cmd = "?";
            if (who is null) reply = new { ok = false, error = "caller not identified" };
            else if (line is null) reply = new { ok = false, error = "bad request" };
            else
            {
                cmd = ReadCmd(line);
                reply = Run(cmd, who);
            }
            log.LogInformation("pipe: {Cmd} from {User} (pid {Pid}, session {Session}, {Exe})", cmd, who?.Name ?? "unknown", who?.Pid, who?.Session, who?.Exe);
            await Ipc.WriteLineAsync(s, reply, cts.Token);
        }
        catch (Exception e) { log.LogWarning(e, "pipe request failed"); }
    }

    private static string ReadCmd(string line)
    {
        try
        {
            using var doc = JsonDocument.Parse(line);
            var c = doc.RootElement.TryGetProperty("cmd", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            return Array.IndexOf(Ipc.Commands, c) >= 0 ? c : "unknown";
        }
        catch (JsonException) { return "unknown"; }
    }

    private static Caller? Identify(NamedPipeServerStream s)
    {
        IntPtr h = s.SafePipeHandle.DangerousGetHandle();
        if (!PipeNative.GetNamedPipeClientProcessId(h, out uint pid)) return null;
        PipeNative.GetNamedPipeClientSessionId(h, out uint session);
        Caller? c = null;
        try
        {
            s.RunAsClient(() =>
            {
                using var id = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
                // Anonymous (or no impersonation allowed by the client) gives no usable user: refuse
                if (id.User is null || id.IsAnonymous || id.ImpersonationLevel == TokenImpersonationLevel.Anonymous) return;
                c = new Caller(id.User.Value, id.Name, pid, session, PipeNative.ProcessPath(pid), id.ImpersonationLevel.ToString());
            });
        }
        catch (Exception) { return null; }
        return c;
    }

    private object Run(string cmd, Caller who)
    {
        switch (cmd)
        {
            case "hello":
                return new { ok = true, service = "ItInvAgentP0", version = typeof(PipeServer).Assembly.GetName().Version?.ToString(), runsAs = WindowsIdentity.GetCurrent().Name, time = DateTime.Now };
            case "whoami":
                return new { ok = true, caller = who };
            case "sync":
                // P0: not connected to any inventory server; this only proves the round trip
                return new { ok = true, message = "Sync requested (P0 test: no server is connected)." };
            case "flushdns":
                if (!Allow(who, "flushdns", TimeSpan.FromSeconds(10))) return new { ok = false, error = "Please wait a few seconds before trying again." };
                bool done = DnsFlushResolverCache();
                return new { ok = done, message = done ? "DNS cache cleared." : "Windows refused to clear the DNS cache." };
            default:
                return new { ok = false, error = "unknown command" };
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
