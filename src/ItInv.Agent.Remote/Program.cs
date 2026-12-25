// IT Inventory Agent: the remote support helper.
// The service starts it as SYSTEM in the console session for ONE session, after it has checked the inventory's signed
// order and (in "Ask the person" mode) the person said yes. It has no window. Its settings (the relay address and the
// session's one-time device secret) come on stdin, never on the command line; it ends when the service closes stdin,
// the technician leaves, or the time is up.
//
// stdin, from the service (one JSON object per line): first the settings
//   {"url":"wss://.../agent/ws/rc/<sid>/d","token":"..","wait":true,"status":"..","minutes":60,"refuse":".."}
// then {"t":"go"} (may stream now), {"t":"status","text"}, {"t":"chat","text"} (the person's reply),
//      {"t":"screen","locked":bool}, {"t":"bye","why"}
// stdout, to the service: {"t":"ready"}, {"t":"viewer"} (the technician's browser joined), {"t":"chat","text"} (from IT),
//      {"t":"log","text"}, {"t":"end","why","lost"} (lost: the connection dropped, nobody ended it)
using System.Collections.Concurrent;
using System.Text;
using System.Text.Json.Nodes;

namespace ItInv.Agent.Remote;

internal static class Program
{
    private static readonly object OutLock = new();
    private static Stream? _stdout;

    private static int Main()
    {
        Native.SetProcessDpiAwarenessContext(Native.DpiPerMonitorV2);   // physical pixels everywhere
        _stdout = Console.OpenStandardOutput();
        var stdin = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false), false, 4096);
        string? first;
        try { first = stdin.ReadLine(); } catch (IOException) { return 2; }
        var settings = Settings.Parse(first);
        if (settings is null) { Out(new JsonObject { ["t"] = "end", ["why"] = "bad settings" }); return 2; }
        return new Session(settings).Run(stdin);
    }

    /// <summary>One line to the service.</summary>
    public static void Out(JsonObject o)
    {
        var bytes = Encoding.UTF8.GetBytes(o.ToJsonString() + "\n");
        lock (OutLock)
        {
            try { _stdout?.Write(bytes); _stdout?.Flush(); }
            catch (IOException) { }
        }
    }

    public static void Log(string text) => Out(new JsonObject { ["t"] = "log", ["text"] = text });

    public static JsonObject? Parse(string? line)
    {
        if (line is null || line.Length > 70000) return null;
        try { return JsonNode.Parse(line) as JsonObject; }
        catch (System.Text.Json.JsonException) { return null; }
    }

    public static string Str(JsonObject m, string k, int max = 2000)
    {
        var s = m[k] is JsonValue v && v.TryGetValue(out string? x) ? x : "";
        return s.Length > max ? s[..max] : s;
    }
}

internal sealed record Settings(Uri Url, string Token, bool Wait, string Status, int Minutes, string Refuse)
{
    public static Settings? Parse(string? line)
    {
        var o = Program.Parse(line);
        if (o is null) return null;
        string url = Program.Str(o, "url", 500), token = Program.Str(o, "token", 200);
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != "wss" && u.Scheme != "ws") || token.Length < 16) return null;
        int minutes = o["minutes"] is JsonValue mv && mv.TryGetValue(out int mi) ? Math.Clamp(mi, 1, 240) : 60;
        bool wait = o["wait"] is JsonValue wv && wv.TryGetValue(out bool w) && w;
        return new Settings(u, token, wait, Program.Str(o, "status", 300), minutes, Program.Str(o, "refuse", 300));
    }
}

/// <summary>One remote support session: the relay link, the capture thread and the service's instructions.</summary>
/// <summary>Milliseconds, exact (Environment.TickCount64 only moves every ~16 ms).</summary>
internal static class Clock
{
    public static long Ms => System.Diagnostics.Stopwatch.GetTimestamp() * 1000 / System.Diagnostics.Stopwatch.Frequency;
}

internal sealed class Session(Settings s)
{
    private readonly ConcurrentQueue<JsonObject> _input = new();
    private readonly ManualResetEventSlim _done = new();
    private readonly object _paceLock = new();
    private readonly Queue<(uint Seq, int Bytes, long At, bool Sample)> _inflight = new();

    // Quality, as the technician chose it in the viewer: "auto" (default), "best", "balanced" or "fast". The level in
    // use: 0 Best quality (24-bit colour, up to 25 updates/s), 1 Balanced (15-bit, 20/s), 2 Fastest (12-bit, 10/s).
    // Auto starts Balanced and moves by what the link does: how much longer than its best small updates take to be
    // acknowledged (a far-away server alone is no reason for a worse picture), and how often changes had to wait.
    private static readonly byte[] LevelMask = [0xFF, 0xF8, 0xF0];
    private static readonly int[] LevelGap = [40, 50, 100];
    // How much may be on the way: it starts here and follows the link (see Ack), up to LevelMax, which also keeps the
    // data a session uses within bounds when the whole screen moves.
    private const int StartBytes = 192 * 1024, MinBytes = 48 * 1024;
    private static readonly int[] LevelMax = [1024 * 1024, 640 * 1024, 384 * 1024];
    private int _bytesWin = StartBytes;
    private long _cutAt;
    private static readonly string[] LevelName = ["best", "balanced", "fast"];
    private volatile string _quality = "auto";
    private volatile int _level = 1;
    private double _ackMs = -1;         // small updates' time to be acknowledged, smoothed
    private double _baseMs = -1;        // the best of it lately: the distance alone, without anything queued up
    private double _minNow = -1;        // the best in the current 30 s
    private long _minAt;
    private int _needRuns = 2;          // good runs before a step up (more after each step down, so it does not swing)
    private long _waitMs, _evalAt, _lastLoop;
    private int _goodRuns;
    private int _inflightBytes;
    private long _lastSend;
    private readonly Link _link = new();      // the relay: always connected; chat and the session's end use it
    private Direct? _direct;                  // straight to the technician's browser, when the networks allow it
    private bool _onDirect;                   // the picture goes there now (capture thread only)
    private readonly object _inLock = new();
    private List<string>? _early = [];        // input that came by the direct link before the relay's last input did
    private string? _why;
    private bool _tellViewer = true, _lost;
    private volatile bool _go, _viewer, _full;
    private volatile int _monitor;
    private volatile string _status = "";

    public int Run(TextReader stdin)
    {
        try { _link.ConnectAsync(s.Url, s.Token, TimeSpan.FromSeconds(20)).GetAwaiter().GetResult(); }
        catch (Exception e)
        {
            Program.Out(new JsonObject { ["t"] = "end", ["why"] = "could not reach the relay (" + e.GetType().Name + ")" });
            return 3;
        }
        if (s.Refuse.Length > 0)
        {
            _link.SendText(new JsonObject { ["t"] = "bye", ["why"] = s.Refuse }.ToJsonString());
            _link.CloseAsync().Wait(5000);
            Program.Out(new JsonObject { ["t"] = "end", ["why"] = s.Refuse });
            return 0;
        }
        Program.Out(new JsonObject { ["t"] = "ready" });
        _status = s.Status;
        _go = !s.Wait;
        new Thread(() => StdinLoop(stdin)) { IsBackground = true, Name = "stdin" }.Start();
        var capture = new Thread(CaptureLoop) { IsBackground = true, Name = "capture" };
        capture.Start();
        _ = _link.ReceiveAsync(OnText).ContinueWith(t => End(t.Result, false, true), TaskScheduler.Default);
        if (!_done.Wait(TimeSpan.FromMinutes(s.Minutes))) End("the time for this session is up");
        capture.Join(3000);
        if (_tellViewer) _link.SendText(new JsonObject { ["t"] = "bye", ["why"] = _why }.ToJsonString());
        _link.CloseAsync().Wait(5000);
        Program.Out(new JsonObject { ["t"] = "end", ["why"] = _why, ["lost"] = _lost });
        return 0;
    }

    private void End(string why, bool tellViewer = true, bool lost = false)
    {
        lock (_done)
        {
            if (_done.IsSet) return;
            _why = why; _tellViewer = tellViewer; _lost = lost;
            _done.Set();
        }
    }

    private void Send(JsonObject o) => _link.SendText(o.ToJsonString());

    private void StdinLoop(TextReader stdin)
    {
        try
        {
            string? line;
            while ((line = stdin.ReadLine()) is not null)
            {
                var m = Program.Parse(line);
                if (m is null) continue;
                switch (Program.Str(m, "t"))
                {
                    case "go":
                        _go = true; _full = true;
                        break;
                    case "status":
                        _status = Program.Str(m, "text", 300);
                        Send(new JsonObject { ["t"] = "status", ["text"] = _status });
                        break;
                    case "chat":
                        Send(new JsonObject { ["t"] = "chat", ["from"] = "pc", ["text"] = Program.Str(m, "text") });
                        break;
                    case "screen":
                        Send(new JsonObject { ["t"] = "screen", ["locked"] = m["locked"] is JsonValue v && v.TryGetValue(out bool b) && b });
                        break;
                    case "bye":
                        End(Program.Str(m, "why", 300));
                        return;
                }
            }
        }
        catch (IOException) { }
        End("the service ended the session");
    }

    /// <summary>
    /// A message over the direct link: input, confirmations and view settings, as over the relay. Held back until the
    /// relay has delivered everything sent before the switch ("rtc-in"), so a key or button never goes up before down.
    /// </summary>
    private void OnDirectText(string text)
    {
        lock (_inLock)
        {
            if (_early is not null) { if (_early.Count < 1000) _early.Add(text); return; }
            OnText(text, true);
        }
    }

    private void OnText(string text) => OnText(text, false);

    /// <summary>A text message from the technician's browser, or from the relay.</summary>
    private void OnText(string text, bool direct)
    {
        var m = Program.Parse(text);
        if (m is null) return;
        string t = Program.Str(m, "t");
        if (direct && t is not ("ack" or "ping" or "full" or "q" or "mon" or "fx" or "m" or "b" or "w" or "k" or "sas")) return;
        switch (t)
        {
            case "rtc-offer":
                // only after the person said yes (or the PC needs no yes): it shows this PC's addresses to the other side
                if (!_go || _direct is not null) return;
                _direct = Direct.Accept(Program.Str(m, "sdp", 60000), m["ice"] as JsonArray, Send, OnDirectText);
                return;
            case "rtc-ice":
                _direct?.AddCandidate(Program.Str(m, "cand", 1001), Program.Str(m, "mid", 65));
                return;
            case "rtc-in":
                lock (_inLock)
                {
                    if (_early is not { } held) return;
                    _early = null;
                    foreach (var x in held) OnText(x, true);
                }
                return;
            case "rtc-lost":
                _direct?.Close();
                return;
            case "live":
                if (_viewer) return;
                _viewer = true; _full = true;
                Program.Out(new JsonObject { ["t"] = "viewer" });
                if (!_go && _status.Length > 0) Send(new JsonObject { ["t"] = "status", ["text"] = _status });
                return;
            case "stop":
            case "ended":
                End("The connection was lost.", false, true);      // a technician who closes the viewer says "bye" first
                return;
            case "bye":
                End("the technician ended the session", false);
                return;
            case "ack":
                if (m["n"] is JsonValue nv && nv.TryGetValue(out long n)) Ack(n);
                return;
            case "ping":
                // the viewer's connection-quality indicator measures the round trip with these
                if (m["n"] is JsonValue pv && pv.TryGetValue(out long pn))
                {
                    var pong = new JsonObject { ["t"] = "pong", ["n"] = pn };
                    if (!direct || _direct?.SendText(pong.ToJsonString()) != true) Send(pong);   // back the way it came
                }
                return;
            case "full":
                _full = true;
                return;
            case "q":
                var q = Program.Str(m, "mode");
                if (q is not ("auto" or "best" or "balanced" or "fast")) return;
                _quality = q;
                if (q != "auto") SetLevel(Array.IndexOf(LevelName, q));
                else TellQuality();
                return;
            case "mon":
                if (m["i"] is JsonValue iv && iv.TryGetValue(out int i)) _monitor = Math.Clamp(i, 0, 15);
                return;
            case "fx":
                // "Simplify the PC's screen while connected" (the viewer's switch): the app in the person's session does it
                if (m["on"] is JsonValue fv && fv.TryGetValue(out bool fon)) Program.Out(new JsonObject { ["t"] = "fx", ["on"] = fon });
                return;
            case "chat":
                var said = Program.Str(m, "text").Trim();
                if (said.Length > 0) Program.Out(new JsonObject { ["t"] = "chat", ["text"] = said });
                return;
            case "m": case "b": case "w": case "k": case "sas":
                if (_go && _input.Count < 1000) _input.Enqueue(m);
                return;
        }
    }

    private void Ack(long n)
    {
        long now = Clock.Ms;
        lock (_paceLock)
            while (_inflight.Count > 0 && _inflight.Peek().Seq <= n)
            {
                var x = _inflight.Dequeue();
                bool full = _inflightBytes >= _bytesWin * 3 / 4;
                _inflightBytes -= x.Bytes;
                double ms = now - x.At;
                if (_baseMs < 0 || ms < _baseMs) _baseMs = ms;
                // more on the way while that adds no real delay, less as soon as it does
                double queued = ms - _baseMs;
                if (queued < 150) { if (full) _bytesWin = Math.Min(_bytesWin + x.Bytes / 2, LevelMax[_level]); }
                else if (queued > 300 && now - _cutAt > ms) { _bytesWin = Math.Max(_bytesWin * 7 / 10, MinBytes); _cutAt = now; }
                if (!x.Sample) continue;
                _ackMs = _ackMs < 0 ? ms : _ackMs * 0.7 + ms * 0.3;
                if (_minNow < 0 || ms < _minNow) _minNow = ms;
                if (now - _minAt >= 30000)   // a new best every 30 s, so a link that got slower for good is followed
                {
                    if (_minAt > 0) _baseMs = _minNow;
                    _minNow = ms; _minAt = now;
                }
            }
    }

    /// <summary>A new level: better = the whole screen again at that quality (what is shown keeps its old colours otherwise).</summary>
    private void SetLevel(int level)
    {
        level = Math.Clamp(level, 0, 2);
        int was = _level;
        _level = level;
        if (level < was) _full = true;
        TellQuality();
    }

    private void TellQuality() => Send(new JsonObject { ["t"] = "quality", ["mode"] = _quality, ["level"] = LevelName[_level] });

    /// <summary>Auto: every 3 s, a step down when the link cannot keep up, a step up after a while of one that can.</summary>
    private void AutoQuality(long now)
    {
        if (_quality != "auto" || now < _evalAt) return;
        long span = now - (_evalAt - 3000);
        double waited = span > 0 ? (double)_waitMs / span : 0;
        _evalAt = now + 3000; _waitMs = 0;
        double ack, extra;
        lock (_paceLock) { ack = _ackMs; extra = _ackMs < 0 ? 0 : _ackMs - _baseMs; }   // extra: waiting on the way, beyond the distance
        if (ack > 1200 || extra > 250 || waited > 0.6)
        {
            _goodRuns = 0;
            if (_level < 2) { _needRuns = Math.Min(_needRuns * 2, 20); SetLevel(_level + 1); }
        }
        else if (ack >= 0 && extra < 100 && waited < 0.2) { if (++_goodRuns >= _needRuns && _level > 0) { _goodRuns = 0; SetLevel(_level - 1); } }
        else _goodRuns = 0;
    }

    /// <summary>
    /// How many updates may be on the way: enough to fill the distance (a link of 250 ms with only 2 on the way shows
    /// 8 a second, however fast it is), but back to 2 as soon as they start to queue up. Under _paceLock.
    /// </summary>
    private int Window()
    {
        if (_baseMs < 0) return 3;
        if (_ackMs >= 0 && _ackMs - _baseMs > 250) return 2;
        return Math.Clamp((int)Math.Ceiling(_baseMs / LevelGap[_level]) + 2, 3, 12);
    }

    /// <summary>A few updates (Window), so many bytes (_bytesWin) on the way, and so many a second: the screen never queues up behind a slow link.</summary>
    private bool CanSend(long now)
    {
        lock (_paceLock)
        {
            if (_inflight.Count > 0 && now - _lastSend > 5000) { _inflight.Clear(); _inflightBytes = 0; }   // acks lost: start over
            return !Busy() && now - _lastSend >= LevelGap[_level];
        }
    }

    private bool Busy() => _inflight.Count > 0 && (_inflight.Count >= Window() || _inflightBytes >= Math.Min(_bytesWin, LevelMax[_level]));

    private bool LinkBusy() { lock (_paceLock) return Busy(); }

    private void Sent(uint seq, int bytes, long now)
    {
        // the link's delay is measured on small updates with nothing big in front of them
        lock (_paceLock) { _inflightBytes += bytes; _inflight.Enqueue((seq, bytes, now, _inflightBytes <= 32 * 1024)); _lastSend = now; }
    }

    /// <summary>A part of the picture, over the link in use. Both ends see every one of them, in order.</summary>
    private void Picture(byte[] data)
    {
        if (_onDirect) _direct!.SendBinary(data);   // failed: FollowLink goes back to the relay with the whole screen
        else _link.SendBinary(data);
    }

    /// <summary>To the direct link once it is up, and back to the relay when it is gone.</summary>
    private void FollowLink()
    {
        bool up = _direct?.IsOpen == true;
        if (up == _onDirect) return;
        _onDirect = up;
        // in order behind the last picture sent over the relay: from here the viewer takes the direct link's
        Send(new JsonObject { ["t"] = up ? "rtc-on" : "rtc-off" });
        if (!up)
        {
            Program.Log("direct connection: gone, back over the relay");
            _direct!.Close();
            Input.ReleaseAll();      // a key's "up" may have been lost with it
            _full = true;
        }
        lock (_paceLock) { _ackMs = _baseMs = _minNow = -1; _minAt = 0; _needRuns = 2; _bytesWin = StartBytes; }   // another link
        _goodRuns = 0;
    }

    private void CaptureLoop()
    {
        using var cap = new Capture();
        var enc = new Encoder();
        nint desk = 0;
        string deskName = "";
        long nextDesk = 0, nextErr = 0, lastInput = -10000;
        int mon = -1;
        try
        {
            while (!_done.IsSet)
            {
                if (!(_go && _viewer)) { _input.Clear(); Thread.Sleep(50); continue; }
                long now = Clock.Ms;
                FollowLink();

                // follow the screen Windows is showing: normal desktop, lock / sign-in screen, UAC
                if (now >= nextDesk || !cap.IsOpen)
                {
                    nextDesk = now + 250;
                    nint d = Native.InputDesktop(out string name);
                    if (d != 0 && name != deskName && Native.SetThreadDesktop(d) != 0)
                    {
                        if (desk != 0) Native.CloseDesktop(desk);
                        desk = d; deskName = name;
                        cap.Close();
                        Send(new JsonObject { ["t"] = "desk", ["name"] = name });
                    }
                    else if (d != 0) Native.CloseDesktop(d);
                }

                int want = _monitor;
                if (want != mon) { mon = want; cap.Close(); }
                if (!cap.IsOpen)
                {
                    if (!cap.Open(mon))
                    {
                        if (mon != 0 && cap.LastError.StartsWith("no monitor", StringComparison.Ordinal)) { _monitor = 0; continue; }
                        if (now >= nextErr) { Program.Log("capture: " + cap.LastError); nextErr = now + 10000; }
                        Thread.Sleep(200);
                        continue;
                    }
                    if (enc.Width != cap.Width || enc.Height != cap.Height) { enc.Init(cap.Width, cap.Height); _full = true; }
                    var mons = new JsonArray();
                    foreach (var x in Capture.Monitors())
                        mons.Add((JsonNode)new JsonObject { ["i"] = x.Index, ["w"] = x.Width, ["h"] = x.Height, ["primary"] = x.Left == 0 && x.Top == 0 });
                    Send(new JsonObject { ["t"] = "hello", ["w"] = cap.Width, ["h"] = cap.Height, ["mon"] = mon, ["mons"] = mons, ["desk"] = deskName, ["rtc"] = true });
                    TellQuality();
                    if (_evalAt == 0) _evalAt = now + 3000;
                }
                if (_full)
                {
                    _full = false;
                    enc.Reset();
                    lock (_paceLock) { _inflight.Clear(); _inflightBytes = 0; }
                    Picture(enc.ResetMessage());
                }

                while (_input.TryDequeue(out var m))
                {
                    lastInput = now;
                    if (Program.Str(m, "t") == "sas") Input.SecureAttention();
                    else Input.Apply(m, cap);
                }

                // shorter waits while the technician is typing or pointing: their input is applied between two waits
                if (cap.Next(now - lastInput < 2000 ? 5u : 16u, enc) < 0) { cap.Close(); continue; }
                now = Clock.Ms;
                var shape = enc.TakeShape();
                if (shape is not null) Picture(shape);
                enc.Mask = LevelMask[_level];
                bool work = enc.HasWork;
                if (work && CanSend(now))
                {
                    var frame = enc.Build(out uint seq);
                    if (frame is not null) { Sent(seq, frame.Length, now); Picture(frame); }
                }
                else if (work && _lastLoop > 0 && LinkBusy()) _waitMs += now - _lastLoop;   // changes waiting for the link
                _lastLoop = now;
                AutoQuality(now);
            }
        }
        catch (Exception e)
        {
            Program.Log("capture stopped: " + e.GetType().Name + ": " + e.Message);
            End("the screen could not be captured");
        }
        finally
        {
            try { Input.ReleaseAll(); } catch (Exception) { }
        }
    }
}
