using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ItInv.Agent.Service;

/// <summary>
/// The IT controls' details for the desktop app (what each control does on this PC, in plain words), kept behind
/// the PIN IT chose in the inventory. The record the agent keeps (app-info.json, signed with this PC's key) holds the
/// details and the PIN rule; the app's "info" never carries either, and "details" returns them only for the right PIN:
///  - off:   anyone at the PC;
///  - time:  this PC's clock read backwards, 24-hour or 12-hour as it shows it: 22:18 -> 8122, 10:18 PM -> 810
///           (this minute or the one before);
///  - fixed: a PIN IT chose, checked against its PBKDF2-SHA256 hash.
/// Five wrong PINs in a row lock it for 5 minutes for everyone on the PC.
///
/// Pausing a control from the app needs more than the PIN: a pause code from the inventory (the PC's asset page,
/// Policies tab). The code is made for this PC, one control and one length of time, from a key only this PC and the
/// inventory have (pause_key in the signed record, never given to the app), and works for about 15 minutes. The
/// service writes the pause into the agent's folder (pc-pauses.json); the agent lifts that control until then, also
/// with no server, and tells the inventory at its next contact, where the pause shows and can be ended.
/// Wrong codes count with wrong PINs.
/// </summary>
public sealed class Details(ILogger<Details> log, EngineHost engine)
{
    private const int MaxTries = 5;
    private static readonly TimeSpan LockFor = TimeSpan.FromMinutes(5);
    private readonly object _gate = new();
    private int _wrong;
    private DateTime _lockedUntil = DateTime.MinValue;

    /// <summary>
    /// The record for the app: without the details, the PIN rule and the pause key; with which controls have details,
    /// the PIN's kind, whether controls can be paused here, and pauses made on this PC that the inventory has not
    /// heard of yet.
    /// </summary>
    public JsonObject ForApp(JsonObject reply)
    {
        if (reply["info"] is not JsonObject info) return reply;
        var copy = (JsonObject)info.DeepClone();
        var keys = new JsonArray();
        if (copy["details"] is JsonObject d) foreach (var kv in d) keys.Add((JsonNode?)JsonValue.Create(kv.Key));
        var mode = Mode(copy["pin"]);
        bool canPause = PauseKey(copy) is not null;
        copy.Remove("details");
        copy.Remove("pin");
        copy.Remove("pause_key");
        if (keys.Count > 0) { copy["details_for"] = keys; copy["details_pin"] = mode; }
        if (canPause) copy["can_pause"] = true;
        // pauses made here: shown at once, before the inventory confirms them
        if (copy["controls"] is JsonArray controls)
        {
            var local = LocalPauses();
            foreach (var c in controls.OfType<JsonObject>())
            {
                var k = c["key"] is JsonValue kv2 && kv2.TryGetValue(out string? ks) ? ks : "";
                if (k is null || !local.TryGetValue(k, out var until)) continue;
                long have = c["paused_until"] is JsonValue pv && pv.TryGetValue(out long ph) ? ph : 0;
                if (until > have) c["paused_until"] = until;
            }
        }
        reply["info"] = copy;
        return reply;
    }

    // ── Pause a control with a code from the inventory ──

    /// <summary>The lengths of a pause, in minutes (the same in the inventory).</summary>
    public static readonly int[] PauseMinutes = [15, 30, 60, 180, 480, 1440];
    private static readonly string[] Areas = ["settings", "appctl", "devctl", "webctl"];

    private static string? PauseKey(JsonObject info) =>
        info["pause_key"] is JsonValue v && v.TryGetValue(out string? k) && k is { Length: 64 } && k.All(char.IsAsciiHexDigit) ? k : null;

    private string? PauseFile => engine.Agent is { } a ? Path.Combine(a.Dir, "pc-pauses.json") : null;

    /// <summary>Pauses made on this PC that are still on: area => until (unix).</summary>
    private Dictionary<string, long> LocalPauses()
    {
        var o = new Dictionary<string, long>();
        var f = PauseFile;
        try
        {
            if (f is null || !File.Exists(f) || JsonNode.Parse(File.ReadAllText(f)) is not JsonObject j || j["pauses"] is not JsonArray a) return o;
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            foreach (var p in a.OfType<JsonObject>())
            {
                string area = p["area"] is JsonValue av && av.TryGetValue(out string? s) ? s ?? "" : "";
                long until = p["until"] is JsonValue uv && uv.TryGetValue(out long u) ? u : 0;
                if (Areas.Contains(area) && until > now) o[area] = Math.Max(o.GetValueOrDefault(area), until);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException) { }
        return o;
    }

    /// <summary>The 8-digit code for a pause (the inventory makes the same one): HMAC-SHA256 of "area|minutes|window".</summary>
    public static string Code(string key, string area, int minutes, long window)
    {
        var h = HMACSHA256.HashData(Encoding.ASCII.GetBytes(key), Encoding.ASCII.GetBytes(area + "|" + minutes + "|" + window));
        uint n = (uint)(h[0] << 24 | h[1] << 16 | h[2] << 8 | h[3]);
        return (n % 100_000_000).ToString("D8", System.Globalization.CultureInfo.InvariantCulture);
    }

    public JsonObject Pause(string area, int minutes, string code, Caller who)
    {
        if (!Areas.Contains(area)) return Fail("There is no such control.");
        if (!PauseMinutes.Contains(minutes)) return Fail("Choose how long to pause.");
        if (engine.AppInfo()["info"] is not JsonObject info || PauseKey(info) is not { } key)
            return Fail("Pausing from this PC is not set up yet. Try again after the next sync.");
        var f = PauseFile;
        if (f is null) return Fail("The agent is not installed on this PC.");
        code = new string((code ?? "").Where(char.IsAsciiDigit).ToArray());
        long win = 0;
        lock (_gate)
        {
            var now = DateTime.UtcNow;
            if (now < _lockedUntil)
                return Fail("Too many wrong codes. Try again in " + Math.Max(1, (int)Math.Ceiling((_lockedUntil - now).TotalMinutes)) + " minute(s).");
            // a code works in its own 5-minute window and the 3 after it (15-20 minutes), and 5 minutes early (a PC clock running slow)
            long w0 = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 300;
            bool ok = false;
            if (code.Length == 8)
            {
                var given = Encoding.ASCII.GetBytes(code);
                for (long w = w0 - 3; w <= w0 + 1; w++)
                {
                    if (CryptographicOperations.FixedTimeEquals(given, Encoding.ASCII.GetBytes(Code(key, area, minutes, w)))) { ok = true; win = w; }
                }
            }
            if (!ok)
            {
                _wrong++;
                log.LogWarning("Pause from the app: wrong code from {User} for {Area} ({Tries} in a row)", who.Name, area, _wrong);
                if (_wrong >= MaxTries) { _wrong = 0; _lockedUntil = now + LockFor; return Fail("Too many wrong codes. Try again in 5 minutes."); }
                return Fail("That code is not right, or it is older than 15 minutes. Check the control and the time chosen: the code is only for those.");
            }
            _wrong = 0;
        }
        long until = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + minutes * 60L;
        try
        {
            // keep the other controls' pauses; this control's new pause replaces its old one
            var list = new JsonArray();
            if (File.Exists(f) && JsonNode.Parse(File.ReadAllText(f)) is JsonObject j && j["pauses"] is JsonArray a)
            {
                foreach (var p in a.OfType<JsonObject>())
                {
                    string pa = p["area"] is JsonValue av && av.TryGetValue(out string? s) ? s ?? "" : "";
                    if (pa != area && Areas.Contains(pa)) list.Add((JsonNode?)p.DeepClone());
                }
            }
            list.Add((JsonNode?)new JsonObject
            {
                ["area"] = area, ["until"] = until, ["minutes"] = minutes, ["win"] = win, ["code"] = code,
                ["by"] = who.Name, ["at"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            });
            var o = new JsonObject { ["v"] = 1, ["pauses"] = list };
            File.WriteAllText(f + ".tmp", o.ToJsonString());
            File.Move(f + ".tmp", f, true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            log.LogWarning(e, "Pause from the app: could not be saved");
            return Fail("The pause could not be saved: " + e.Message);
        }
        log.LogWarning("Pause from the app: {Area} paused for {Minutes} minutes by {User} with a code from IT", area, minutes, who.Name);
        engine.Sync(force: true);     // the agent lifts it now (the web filter sees it within seconds by itself)
        var t = DateTimeOffset.FromUnixTimeSeconds(until).LocalDateTime;
        return new JsonObject { ["ok"] = true, ["until"] = until, ["message"] = "Paused until " + t.ToString("t") + (t.Date != DateTime.Today ? " " + t.ToString("ddd d MMM") : "") + ". It comes back on by itself, and IT sees the pause." };
    }

    private static string Mode(JsonNode? pin)
    {
        var m = pin?["mode"] is JsonValue v && v.TryGetValue(out string? s) ? s : "time";
        return m is "off" or "time" or "fixed" ? m : "time";
    }

    /// <summary>The details for the PIN given, or a message for the person.</summary>
    public JsonObject Get(string pin, Caller who)
    {
        if (engine.AppInfo()["info"] is not JsonObject info || info["details"] is not JsonObject details)
            return Fail("There are no details from IT for this PC yet. Try again after the next sync.");
        var rule = info["pin"];
        var mode = Mode(rule);
        lock (_gate)
        {
            if (mode != "off")
            {
                var now = DateTime.UtcNow;
                if (now < _lockedUntil)
                    return Fail("Too many wrong PINs. Try again in " + Math.Max(1, (int)Math.Ceiling((_lockedUntil - now).TotalMinutes)) + " minute(s).");
                if (!Check(mode, rule, pin))
                {
                    _wrong++;
                    log.LogWarning("IT controls' details: wrong PIN from {User} ({Tries} in a row)", who.Name, _wrong);
                    if (_wrong >= MaxTries) { _wrong = 0; _lockedUntil = now + LockFor; return Fail("Too many wrong PINs. Try again in 5 minutes."); }
                    return Fail("That PIN is not right.");
                }
                _wrong = 0;
                log.LogInformation("IT controls' details opened by {User}", who.Name);
            }
        }
        return new JsonObject { ["ok"] = true, ["details"] = details.DeepClone() };
    }

    private static bool Check(string mode, JsonNode? rule, string pin)
    {
        pin = (pin ?? "").Trim();
        if (pin.Length is < 3 or > 8 || !pin.All(char.IsAsciiDigit)) return false;
        var given = Encoding.ASCII.GetBytes(pin);
        if (mode == "time")
        {
            // the clock as the PC may show it - 24-hour (20:45 -> 5402) or 12-hour (8:45 PM -> 548, or 08:45 -> 5480) -
            // this minute or the one before (the person may read the clock just as it turns)
            var now = DateTime.Now;
            bool ok = false;
            foreach (var t in new[] { now, now.AddMinutes(-1) })
                foreach (var f in new[] { "HHmm", "hhmm", "hmm" })
                {
                    var s = t.ToString(f, System.Globalization.CultureInfo.InvariantCulture).ToCharArray();
                    Array.Reverse(s);
                    var want = Encoding.ASCII.GetBytes(new string(s));
                    ok |= want.Length == given.Length && CryptographicOperations.FixedTimeEquals(given, want);
                }
            return ok;
        }
        // fixed: PBKDF2-SHA256 of the PIN, as the inventory stored it
        int iter = rule?["iter"] is JsonValue iv && iv.TryGetValue(out int n) ? n : 0;
        var salt = Hex(rule?["salt"]);
        var hash = Hex(rule?["hash"]);
        if (iter is < 10000 or > 5_000_000 || salt is null || hash is null || hash.Length != 32) return false;
        var got = Rfc2898DeriveBytes.Pbkdf2(given, salt, iter, HashAlgorithmName.SHA256, 32);
        return CryptographicOperations.FixedTimeEquals(got, hash);
    }

    private static byte[]? Hex(JsonNode? n)
    {
        if (n is not JsonValue v || !v.TryGetValue(out string? s) || s is null || s.Length % 2 != 0 || s.Length > 128) return null;
        try { return Convert.FromHexString(s); } catch (FormatException) { return null; }
    }

    private static JsonObject Fail(string m) => new() { ["ok"] = false, ["error"] = m };
}
