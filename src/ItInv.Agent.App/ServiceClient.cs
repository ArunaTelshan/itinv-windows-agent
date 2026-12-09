using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json.Nodes;

namespace ItInv.Agent.App;

/// <summary>An answer from the service: the JSON object, or an error for the person.</summary>
public sealed record Reply(bool Ok, JsonObject? Data, string Error)
{
    public string Str(string key) => Data?[key] is JsonValue v && v.TryGetValue(out string? s) ? s ?? "" : "";

    /// <summary>The service's own words: "message" on success, "error" (or "message") on failure.</summary>
    public string Message => Data is null ? Error : (Str("message") is { Length: > 0 } m ? m : Str("error") is { Length: > 0 } e ? e : Error);
}

/// <summary>
/// Talks to the IT Inventory Agent service on its local pipe: one JSON line out, one back.
/// Before trusting an answer it checks that the pipe really is the service's (owned by SYSTEM and served by the
/// service's process), not a pipe some other program created under the same name.
/// </summary>
public static class ServiceClient
{
    private const string ServiceProcess = "ItInv.Agent.Service";

    public static Task<Reply> Call(string cmd) => Call(new JsonObject { ["cmd"] = cmd });

    public static async Task<Reply> Call(JsonObject request)
    {
        try
        {
            using var c = new NamedPipeClientStream(".", Ipc.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            await c.ConnectAsync(3000, cts.Token);
            var why = CheckServer(c);
            if (why is not null) return new Reply(false, null, "This PC's agent service could not be checked (" + why + ").");
            await Ipc.WriteLineAsync(c, request, cts.Token);
            var line = await Ipc.ReadLineAsync(c, cts.Token, Ipc.MaxReply);
            if (line is null) return new Reply(false, null, "The agent service did not answer.");
            if (JsonNode.Parse(line) is not JsonObject o) return new Reply(false, null, "The agent service gave an answer this app can't read.");
            bool ok = o["ok"] is JsonValue v && v.TryGetValue(out bool b) && b;
            return new Reply(ok, o, "");
        }
        catch (TimeoutException) { return new Reply(false, null, "The IT Inventory Agent service is not running on this PC."); }
        catch (OperationCanceledException) { return new Reply(false, null, "The agent service did not answer in time."); }
        catch (Exception e) { return new Reply(false, null, "Could not reach the agent service (" + e.GetType().Name + ")."); }
    }

    /// <summary>
    /// Null when the other end is our SYSTEM service. A normal user can't read a SYSTEM process's path, so check what
    /// they can: the pipe's owner must be SYSTEM (the service sets it; a pipe made by a normal user is owned by that
    /// user and can't be given away), and the serving process must be the agent service.
    /// </summary>
    private static string? CheckServer(NamedPipeClientStream c)
    {
        try
        {
            var sid = c.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (sid is null || !sid.IsWellKnown(WellKnownSidType.LocalSystemSid)) return "the pipe is not owned by SYSTEM";
        }
        catch (Exception e) { return "pipe owner not readable: " + e.GetType().Name; }

        if (!PipeNative.GetNamedPipeServerProcessId(c.SafePipeHandle.DangerousGetHandle(), out uint pid)) return "no server process";
        try
        {
            using var p = System.Diagnostics.Process.GetProcessById((int)pid);
            if (!p.ProcessName.Equals(ServiceProcess, StringComparison.OrdinalIgnoreCase)) return "served by " + p.ProcessName;
        }
        catch (Exception) { return "server process not found"; }
        return null;
    }

    /// <summary>This copy of the app runs as an elevated administrator ("Run as administrator").</summary>
    public static bool IsElevated()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
}

/// <summary>Small helpers for reading the service's JSON without reflection (Native AOT).</summary>
public static class J
{
    public static string S(JsonNode? n, string key) => n?[key] is JsonValue v && v.TryGetValue(out string? s) ? (s ?? "").Trim() : "";

    public static bool B(JsonNode? n, string key, bool dflt = false) => n?[key] is JsonValue v && v.TryGetValue(out bool b) ? b : dflt;

    public static long L(JsonNode? n, string key) => n?[key] is JsonValue v && v.TryGetValue(out long l) ? l : 0;

    public static DateTime? T(JsonNode? n, string key) => DateTime.TryParse(S(n, key), out var t) ? t : null;

    /// <summary>"10:42", "yesterday 10:42", "3 Dec 10:42".</summary>
    public static string When(DateTime t)
    {
        var d = DateTime.Today - t.Date;
        if (d.TotalDays < 1) return "today " + t.ToString("t");
        if (d.TotalDays < 2) return "yesterday " + t.ToString("t");
        return t.ToString("d MMM") + " " + t.ToString("t");
    }
}
