using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ItInv.Agent.Service;

/// <summary>
/// Remote support sessions (one at a time). The inventory sends a signed order through the agent's live channel; the
/// agent passes it on unchanged (pipe command "rc", SYSTEM only) and this checks it again itself, with this PC's key:
///   {"t":"rc","op":"start"|"stop","sid":32 hex,"url":"wss://.../agent/ws/rc/<sid>/d","token":..,"tech":name,
///    "mode":"ask"|"unattended"|"off","minutes":60,"ts":unix,"exp":unix}
/// Then, by the PC's mode and what its screen shows:
///   Ask the person  - someone signed in and the screen unlocked: the app asks them (30 s, no answer = no); else refused
///   Unattended      - connects at once; whoever is signed in sees who connected, and can stop it
///   Off             - refused
/// An order can pick up a session whose connection dropped ("resume": that session's id): the person who already said
/// yes to the same technician is not asked again within 10 minutes of the drop, while they are still signed in. After
/// a sign-out or a restart they are asked, and a session the person stopped is never picked up.
/// The helper (remote\ItInv.Agent.Remote.exe) runs as SYSTEM in the console session so it can show and control the
/// lock screen, the sign-in screen and UAC. The person's app gets the session's state, chat and Stop through the pipe
/// (rc-events, rc-answer, rc-chat, rc-stop), only for the person signed in to that session.
/// </summary>
public sealed class RemoteHost(ILogger<RemoteHost> log, EngineHost engine) : BackgroundService
{
    public const int AskSeconds = 30;
    private const string SystemSid = "S-1-5-18";
    private static string HelperExe => Path.Combine(AppContext.BaseDirectory, "remote", "ItInv.Agent.Remote.exe");
    private static string AppExe => Path.Combine(AppContext.BaseDirectory, "app", "ItInv.Agent.App.exe");

    private readonly object _lock = new();
    private Live? _live;
    private readonly Dictionary<string, long> _used = [];
    private Yes? _yes;                                     // the person's last yes, for picking a dropped session up
    private readonly HashSet<string> _stopped = [];        // sessions the person stopped (until the service restarts)

    private sealed class Yes(string userSid, string tech, DateTime until)
    {
        public string UserSid { get; } = userSid;
        public string Tech { get; } = tech;
        public DateTime Until { get; } = until;
        public HashSet<string> Sids { get; } = [];
        public DateTime? Dropped { get; set; }
    }
    private TaskCompletionSource _changed = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _version;

    private sealed class Live(string sid, string tech, string mode, uint session, int minutes)
    {
        public string Sid { get; } = sid;
        public string Tech { get; } = tech;
        public string Mode { get; } = mode;
        public uint Session { get; } = session;
        public int Minutes { get; } = minutes;
        public DateTime Started { get; } = DateTime.UtcNow;
        public string? UserSid { get; set; }
        public string Person { get; set; } = "";
        public string Phase { get; set; } = "starting";        // starting, asking, on, ended
        public string? Why { get; set; }
        public DateTime AskUntil { get; set; }
        public bool Viewer { get; set; }
        /// <summary>It ended because the connection dropped (or a session that picks it up took over): nobody ended it.</summary>
        public bool Lost { get; set; }
        public bool Locked { get; set; }
        /// <summary>Wallpaper and animations off on the person's screen while connected (the viewer can switch it off).</summary>
        public bool Fx { get; set; } = true;
        public SessionLauncher.Helper? Helper { get; set; }
        public TaskCompletionSource<bool> Answer { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public List<JsonObject> Chat { get; } = [];
        public int ChatN { get; set; }
        public object WriteLock { get; } = new();
    }

    public static bool IsSystem(Caller who) => who.Sid == SystemSid;

    // ── the order from the inventory (via the agent) ──

    public JsonObject Order(string data, string sig)
    {
        if (data.Length == 0 || !SignatureOk(data, sig)) { log.LogWarning("remote: an order with a wrong signature was refused"); return Fail("bad signature"); }
        JsonObject o;
        try { o = JsonNode.Parse(data) as JsonObject ?? new JsonObject(); }
        catch (System.Text.Json.JsonException) { return Fail("bad order"); }
        if (S(o, "t") != "rc") return Fail("not a remote support order");
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds(), ts = L(o, "ts"), exp = L(o, "exp");
        if (Math.Abs(now - ts) > 300 || now >= exp) return Fail("old order");
        string sid = S(o, "sid");
        if (sid.Length != 32 || !sid.All(char.IsAsciiHexDigitLower)) return Fail("bad session id");
        string op = S(o, "op");
        if (op == "stop") { StopFromIt(sid); return Ok(); }
        if (op != "start") return Fail("unknown operation");

        string url = S(o, "url", 500), token = S(o, "token", 200), tech = S(o, "tech", 80).Trim(), mode = S(o, "mode");
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != "wss" && u.Scheme != "ws") || !u.AbsolutePath.EndsWith("/agent/ws/rc/" + sid + "/d", StringComparison.Ordinal))
            return Fail("bad relay address");
        if (token.Length < 16) return Fail("bad session secret");
        if (mode is not ("ask" or "unattended" or "off")) mode = "ask";
        int minutes = (int)Math.Clamp(L(o, "minutes") is 0 ? 60 : L(o, "minutes"), 5, 240);
        lock (_lock)
        {
            foreach (var k in _used.Where(kv => kv.Value < now - 3600).Select(kv => kv.Key).ToList()) _used.Remove(k);
            if (!_used.TryAdd(sid, now)) return Fail("order already used");
        }
        string resume = S(o, "resume");
        _ = Task.Run(() => Start(sid, url, token, tech.Length > 0 ? tech : "IT", mode, minutes, resume));
        return Ok();
    }

    /// <summary>HMAC-SHA256 of the order with sha256(this PC's key), as the agent checks it (Get-SignKey).</summary>
    private bool SignatureOk(string data, string sig)
    {
        var dir = engine.Agent?.Dir;
        if (dir is null || sig.Length != 64) return false;
        try
        {
            var fi = new FileInfo(Path.Combine(dir, "device.key"));
            if (!fi.Exists || fi.Attributes.HasFlag(FileAttributes.ReparsePoint) || fi.Length > 4096) return false;
            string key = File.ReadAllText(fi.FullName).Trim();
            if (key.Length == 0) return false;
            string signKey = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));
            byte[] want = Encoding.ASCII.GetBytes(Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(signKey), Encoding.UTF8.GetBytes(data))));
            return CryptographicOperations.FixedTimeEquals(want, Encoding.ASCII.GetBytes(sig.ToLowerInvariant()));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    private async Task Start(string sid, string url, string token, string tech, string mode, int minutes, string resume)
    {
        uint? console = SessionLauncher.ConsoleSession();
        var user = console is uint c ? SessionLauncher.SignedIn(c) : null;
        bool locked = console is uint c2 && SessionLauncher.Locked(c2);
        string person = user is { } u ? ShortName(u.Name) : "";
        bool stopped, known;                               // known: this person already said yes to this technician
        lock (_lock)
        {
            stopped = resume.Length > 0 && _stopped.Contains(resume);
            known = resume.Length > 0 && !stopped && _yes is { } y && y.Sids.Contains(resume) && y.Tech == tech && y.UserSid == user?.Sid
                && DateTime.UtcNow < y.Until && (y.Dropped is null || DateTime.UtcNow - y.Dropped < TimeSpan.FromMinutes(10));
        }
        bool ask = mode == "ask" && !known;
        string? refuse =
            stopped ? "The person at the PC stopped the session." :
            mode == "off" ? "Remote support is turned off for this PC." :
            console is null ? "This PC has no screen session right now." :
            ask && user is null ? "Nobody is signed in to this PC to say yes." :
            ask && locked ? "The PC is locked, so nobody can say yes." : null;

        var live = new Live(sid, tech, mode, console ?? 0, minutes) { UserSid = user?.Sid, Person = person, Locked = locked };
        Live? old;
        lock (_lock)
        {
            old = _live; _live = live;
            if (known) { _yes!.Sids.Add(sid); if (old is not null && _yes.Sids.Contains(old.Sid)) old.Lost = true; }
            Bump();
        }
        if (old is not null && old.Phase != "ended") Bye(old, "Another remote session was started.");

        log.LogInformation("remote: {Tech} asked to connect (mode {Mode}, signed in: {User}, locked: {Locked}){Again}{Refused}", tech, mode, user?.Name ?? "nobody", locked, known ? " - picks up a dropped session" : "", refuse is null ? "" : " - refused: " + refuse);
        var settings = new JsonObject
        {
            ["url"] = url, ["token"] = token, ["minutes"] = minutes,
            ["wait"] = ask, ["status"] = ask ? "Waiting for " + person + " to allow the connection..." : "",
        };
        if (refuse is not null) settings["refuse"] = refuse;
        try
        {
            live.Helper = SessionLauncher.StartAsSystem(HelperExe, refuse is null ? console!.Value : 0);
            Write(live, settings);
        }
        catch (Exception e)
        {
            log.LogError(e, "remote: the helper could not be started");
            Ended(live, "The PC could not start remote support.");
            return;
        }
        _ = Task.Run(() => ReadHelper(live));
        if (refuse is not null) { Ended(live, refuse, keepHelper: true); return; }

        if (user is not null) ShowApp(live);
        if (ask)
        {
            lock (_lock) { live.Phase = "asking"; live.AskUntil = DateTime.UtcNow.AddSeconds(AskSeconds); Bump(); }
            var done = await Task.WhenAny(live.Answer.Task, Task.Delay(TimeSpan.FromSeconds(AskSeconds + 2)));
            bool answered = done == live.Answer.Task, yes = answered && live.Answer.Task.Result;
            if (live.Phase == "ended") return;
            if (!yes)
            {
                log.LogInformation("remote: {Person} {Answer}", person, answered ? "said no" : "did not answer");
                Bye(live, answered ? person + " said no." : "No answer from " + person + ".");
                return;
            }
            log.LogInformation("remote: {Person} allowed {Tech} to connect", person, tech);
            lock (_lock) { _yes = new Yes(live.UserSid ?? "", tech, DateTime.UtcNow.AddMinutes(minutes)); _yes.Sids.Add(sid); }
            Write(live, new JsonObject { ["t"] = "go" });
        }
        lock (_lock) { if (live.Phase != "ended") { live.Phase = "on"; Bump(); } }
    }

    /// <summary>
    /// The installer closes the app (its files are replaced), so after an upgrade the signed-in person would lose the
    /// tray icon until they sign in again: start it for them, once per new version, the way sign-in does ("--tray"
    /// honours the inventory's setting, and a second copy just ends).
    /// </summary>
    private void TrayAfterUpgrade()
    {
        try
        {
            string ver = typeof(RemoteHost).Assembly.GetName().Version?.ToString(3) ?? "";
            using var k = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(@"SOFTWARE\IT Inventory Agent");
            if (k is null || (k.GetValue("TrayStartedFor") as string) == ver) return;
            k.SetValue("TrayStartedFor", ver);
            if (SessionLauncher.ConsoleSession() is not uint s || SessionLauncher.SignedIn(s) is null) return;
            SessionLauncher.StartAsUser(AppExe, "--tray", s);
        }
        catch (Exception e) { log.LogDebug("tray after upgrade: {Error}", e.Message); }
    }

    /// <summary>The app in the person's session: the question (Ask mode), then the bar with Stop and the chat.</summary>
    private void ShowApp(Live live)
    {
        try { SessionLauncher.StartAsUser(AppExe, "--remote", live.Session); }
        catch (Exception e) { log.LogWarning("remote: the app could not be shown to {Person}: {Error}", live.Person, e.Message); }
    }

    private async Task ReadHelper(Live live)
    {
        var h = live.Helper;
        if (h is null) return;
        try
        {
            using var r = new StreamReader(h.StdOut, Encoding.UTF8);
            string? line;
            while ((line = await r.ReadLineAsync()) is not null)
            {
                if (line.Length > 70000 || !line.StartsWith('{')) continue;
                JsonObject? m;
                try { m = JsonNode.Parse(line) as JsonObject; } catch (System.Text.Json.JsonException) { continue; }
                if (m is null) continue;
                switch (S(m, "t"))
                {
                    case "viewer": lock (_lock) { live.Viewer = true; Bump(); } break;
                    case "chat": AddChat(live, "it", S(m, "text")); break;
                    case "fx": lock (_lock) { live.Fx = m["on"] is JsonValue fv && fv.TryGetValue(out bool fon) && fon; Bump(); } break;
                    case "log": log.LogInformation("remote helper: {Text}", S(m, "text", 500)); break;
                    case "end":
                        lock (_lock)
                        {
                            if (live.Why is null) live.Lost = m["lost"] is JsonValue lv && lv.TryGetValue(out bool lost) && lost;
                            live.Why ??= S(m, "why", 300);
                        }
                        break;
                }
            }
        }
        catch (IOException) { }
        Ended(live, live.Why ?? "The session ended.");
    }

    private void Ended(Live live, string why, bool keepHelper = false)
    {
        lock (_lock)
        {
            // keepHelper: a refusal, whose helper is still telling the technician why (its reader ends it later)
            if (!keepHelper) live.Helper?.Dispose();
            if (live.Phase == "ended") return;
            log.LogInformation("remote: session with {Tech} ended: {Why}", live.Tech, why);
            live.Phase = "ended";
            live.Why ??= why;
            live.Answer.TrySetResult(false);
            if (_yes is not null && _yes.Sids.Contains(live.Sid))
            {
                if (!live.Lost) _yes = null;                                   // ended on purpose: the next one asks again
                else if (_live == live) _yes.Dropped = DateTime.UtcNow;
            }
            Bump();
        }
        // the app shows "ended" for a moment, then the session is forgotten
        _ = Task.Delay(TimeSpan.FromSeconds(20)).ContinueWith(_ =>
        {
            lock (_lock) { if (_live == live) { _live = null; Bump(); } }
        }, TaskScheduler.Default);
    }

    /// <summary>Tell the helper to end (it says why to the technician), and make sure it does.</summary>
    private void Bye(Live live, string why)
    {
        lock (_lock) { live.Why ??= why; }
        Write(live, new JsonObject { ["t"] = "bye", ["why"] = why });
        int pid = live.Helper?.Pid ?? 0;
        _ = Task.Delay(TimeSpan.FromSeconds(10)).ContinueWith(_ =>
        {
            if (live.Phase == "ended" || pid == 0) return;
            try { using var p = Process.GetProcessById(pid); if (p.ProcessName.Equals("ItInv.Agent.Remote", StringComparison.OrdinalIgnoreCase)) p.Kill(); }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { }
        }, TaskScheduler.Default);
    }

    private void StopFromIt(string sid)
    {
        Live? l;
        lock (_lock) l = _live;
        if (l is not null && l.Sid == sid && l.Phase != "ended") Bye(l, "IT ended the session.");
    }

    private void Write(Live live, JsonObject o)
    {
        var bytes = Encoding.UTF8.GetBytes(o.ToJsonString() + "\n");
        lock (live.WriteLock)
        {
            try { live.Helper?.StdIn.Write(bytes); live.Helper?.StdIn.Flush(); }
            catch (Exception e) when (e is IOException or ObjectDisposedException) { }
        }
    }

    private void AddChat(Live live, string from, string text)
    {
        text = text.Trim();
        if (text.Length == 0) return;
        if (text.Length > 2000) text = text[..2000];
        lock (_lock)
        {
            live.Chat.Add(new JsonObject { ["n"] = ++live.ChatN, ["from"] = from, ["text"] = text, ["at"] = DateTime.Now.ToString("HH:mm") });
            if (live.Chat.Count > 200) live.Chat.RemoveAt(0);
            Bump();
        }
    }

    private void Bump()
    {
        _version++;
        var old = _changed;
        _changed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        old.TrySetResult();
    }

    // ── watching the session: sign-in / sign-out, lock, time ──

    protected override async Task ExecuteAsync(CancellationToken stop)
    {
        try
        {
            await Task.Delay(5000, stop);
            TrayAfterUpgrade();
            while (!stop.IsCancellationRequested)
            {
                await Task.Delay(2000, stop);
                Live? l;
                lock (_lock) l = _live;
                if (l is null || l.Phase is "ended" or "starting") continue;
                if (DateTime.UtcNow > l.Started.AddMinutes(l.Minutes + 1)) { Bye(l, "The time for this session is up."); continue; }
                uint? console = SessionLauncher.ConsoleSession();
                if (console != l.Session) { Bye(l, "The PC's screen session changed (signed out or switched user)."); continue; }
                var user = SessionLauncher.SignedIn(l.Session);
                bool locked = SessionLauncher.Locked(l.Session);
                if (l.UserSid is not null && user?.Sid != l.UserSid) { Bye(l, l.Person + " signed out."); continue; }
                if (l.UserSid is null && user is { } u)
                {
                    // someone signed in on the sign-in screen (e.g. IT, in Unattended mode): they get the bar and Stop
                    lock (_lock) { l.UserSid = u.Sid; l.Person = ShortName(u.Name); Bump(); }
                    ShowApp(l);
                }
                if (locked != l.Locked)
                {
                    lock (_lock) { l.Locked = locked; Bump(); }
                    Write(l, new JsonObject { ["t"] = "screen", ["locked"] = locked });
                }
            }
        }
        catch (OperationCanceledException) { }
        Live? last;
        lock (_lock) last = _live;
        if (last is not null && last.Phase != "ended") Bye(last, "The IT Inventory Agent service stopped.");
    }

    // ── the person's app ──

    private static bool Mine(Live l, Caller who) => l.UserSid is not null && who.Sid == l.UserSid && who.Session == l.Session;

    /// <summary>The session's state and chat for the person's app; waits up to 12 s for a change after version <paramref name="known"/>.</summary>
    public async Task<JsonObject> Events(Caller who, int known)
    {
        Task wait;
        lock (_lock)
        {
            if (_version != known) return Snapshot(who);
            wait = _changed.Task;
        }
        await Task.WhenAny(wait, Task.Delay(12000));
        lock (_lock) return Snapshot(who);
    }

    private JsonObject Snapshot(Caller who)
    {
        var o = new JsonObject { ["ok"] = true, ["v"] = _version };
        var l = _live;
        if (l is null || !Mine(l, who)) { o["phase"] = "none"; return o; }
        o["sid"] = l.Sid; o["phase"] = l.Phase; o["tech"] = l.Tech; o["mode"] = l.Mode; o["why"] = l.Why;
        o["askLeft"] = l.Phase == "asking" ? Math.Max(0, (int)(l.AskUntil - DateTime.UtcNow).TotalSeconds) : 0;
        o["viewer"] = l.Viewer; o["locked"] = l.Locked; o["fx"] = l.Fx;
        var chat = new JsonArray();
        foreach (var c in l.Chat.Skip(Math.Max(0, l.Chat.Count - 50))) chat.Add(c.DeepClone());
        o["chat"] = chat;
        return o;
    }

    public JsonObject Answer(Caller who, string sid, bool allow)
    {
        lock (_lock)
        {
            var l = _live;
            if (l is null || l.Sid != sid || !Mine(l, who)) return Fail("no such request");
            if (l.Phase != "asking") return Fail("the question has already been answered");
            l.Answer.TrySetResult(allow);
        }
        return Ok();
    }

    public JsonObject StopByPerson(Caller who, string sid)
    {
        Live? l;
        lock (_lock) l = _live;
        if (l is null || l.Sid != sid || !Mine(l, who) || l.Phase == "ended") return Fail("no such session");
        lock (_lock)
        {
            _stopped.Add(l.Sid);
            if (_yes is not null && _yes.Sids.Contains(l.Sid)) { _stopped.UnionWith(_yes.Sids); _yes = null; }
        }
        if (l.Phase == "asking") l.Answer.TrySetResult(false);
        else Bye(l, l.Person + " stopped the session.");
        return Ok();
    }

    public JsonObject Chat(Caller who, string sid, string text)
    {
        Live? l;
        lock (_lock) l = _live;
        if (l is null || l.Sid != sid || !Mine(l, who) || l.Phase != "on") return Fail("no session to write to");
        text = text.Trim();
        if (text.Length == 0) return Fail("empty message");
        AddChat(l, "pc", text);
        Write(l, new JsonObject { ["t"] = "chat", ["text"] = text.Length > 2000 ? text[..2000] : text });
        return Ok();
    }

    /// <summary>For the status command (diagnostics): the current session, without its chat or secrets.</summary>
    public JsonObject? Brief()
    {
        lock (_lock)
        {
            var l = _live;
            return l is null ? null : new JsonObject
            {
                ["phase"] = l.Phase, ["tech"] = l.Tech, ["mode"] = l.Mode, ["viewer"] = l.Viewer, ["since"] = l.Started.ToString("s"), ["why"] = l.Why,
            };
        }
    }

    private static string ShortName(string name) { int i = name.LastIndexOf('\\'); return i >= 0 ? name[(i + 1)..] : name; }
    private static JsonObject Ok() => new() { ["ok"] = true };
    private static JsonObject Fail(string error) => new() { ["ok"] = false, ["error"] = error };
    private static string S(JsonObject o, string k, int max = 2000)
    {
        var s = o[k] is JsonValue v && v.TryGetValue(out string? x) ? x : "";
        return s.Length > max ? s[..max] : s;
    }
    private static long L(JsonObject o, string k) => o[k] is JsonValue v && v.TryGetValue(out long n) ? n : 0;
}
