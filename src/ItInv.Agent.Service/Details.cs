using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ItInv.Agent.Service;

/// <summary>
/// The IT controls' details for the desktop app (what each control does on this PC, in plain words), kept behind
/// the PIN IT chose in the inventory. The record the agent keeps (app-info.json, signed with this PC's key) holds the
/// details and the PIN rule; the app's "info" never carries either, and "details" returns them only for the right PIN:
///  - off:   anyone at the PC;
///  - time:  this PC's clock (HH:MM) read backwards, 22:18 -> 8122 (this minute or the one before);
///  - fixed: a PIN IT chose, checked against its PBKDF2-SHA256 hash.
/// Five wrong PINs in a row lock it for 5 minutes for everyone on the PC.
/// </summary>
public sealed class Details(ILogger<Details> log, EngineHost engine)
{
    private const int MaxTries = 5;
    private static readonly TimeSpan LockFor = TimeSpan.FromMinutes(5);
    private readonly object _gate = new();
    private int _wrong;
    private DateTime _lockedUntil = DateTime.MinValue;

    /// <summary>The record for the app: without the details and the PIN rule, with which controls have details and the PIN's kind.</summary>
    public static JsonObject ForApp(JsonObject reply)
    {
        if (reply["info"] is not JsonObject info) return reply;
        var copy = (JsonObject)info.DeepClone();
        var keys = new JsonArray();
        if (copy["details"] is JsonObject d) foreach (var kv in d) keys.Add((JsonNode?)JsonValue.Create(kv.Key));
        var mode = Mode(copy["pin"]);
        copy.Remove("details");
        copy.Remove("pin");
        if (keys.Count > 0) { copy["details_for"] = keys; copy["details_pin"] = mode; }
        reply["info"] = copy;
        return reply;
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
        if (pin.Length is < 4 or > 8 || !pin.All(char.IsAsciiDigit)) return false;
        var given = Encoding.ASCII.GetBytes(pin);
        if (mode == "time")
        {
            // this minute or the one before (the person may read the clock just as it turns)
            var now = DateTime.Now;
            bool ok = false;
            foreach (var t in new[] { now, now.AddMinutes(-1) })
            {
                var s = t.ToString("HHmm", System.Globalization.CultureInfo.InvariantCulture).ToCharArray();
                Array.Reverse(s);
                ok |= CryptographicOperations.FixedTimeEquals(given, Encoding.ASCII.GetBytes(new string(s)));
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
