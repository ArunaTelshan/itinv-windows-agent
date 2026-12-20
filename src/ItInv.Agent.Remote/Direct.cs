using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;

namespace ItInv.Agent.Remote;

/// <summary>
/// The direct connection to the technician's browser (a WebRTC data channel, encrypted end to end with DTLS). The
/// relay introduces the two sides (offer, answer, candidates: their certificates' fingerprints travel over it, so
/// only the session's own viewer can connect) and stays connected: chat and the session's end always use it, and the
/// screen goes back to it whenever the direct link is not there. libdatachannel is linked into the helper; a build
/// without it only uses the relay. One per process (the helper runs one session).
/// </summary>
internal sealed unsafe class Direct
{
    private const string Lib = "datachannel";
    private const int Chunk = 60000;    // browsers take messages of up to 256 KB: bigger ones are cut up ([1 = last | 0] + bytes)

    /// <summary>rtcConfiguration (rtc.h, v0.25).</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct Config
    {
        public byte** IceServers;
        public int IceServersCount;
        public byte* ProxyServer;
        public byte* BindAddress;
        public int CertificateType;
        public byte* CertificatePemFile;
        public byte* KeyPemFile;
        public byte* KeyPemPass;
        public int IceTransportPolicy;
        public byte EnableIceTcp;
        public byte EnableIceUdpMux;
        public byte DisableAutoNegotiation;
        public byte ForceMediaTransport;
        public ushort PortRangeBegin;
        public ushort PortRangeEnd;
        public int Mtu;
        public int MaxMessageSize;
        public byte DisableFingerprintVerification;
    }

    [DllImport(Lib)] private static extern int rtcCreatePeerConnection(Config* config);
    [DllImport(Lib)] private static extern int rtcDeletePeerConnection(int pc);
    [DllImport(Lib)] private static extern int rtcSetLocalDescriptionCallback(int pc, delegate* unmanaged[Cdecl]<int, byte*, byte*, void*, void> cb);
    [DllImport(Lib)] private static extern int rtcSetLocalCandidateCallback(int pc, delegate* unmanaged[Cdecl]<int, byte*, byte*, void*, void> cb);
    [DllImport(Lib)] private static extern int rtcSetStateChangeCallback(int pc, delegate* unmanaged[Cdecl]<int, int, void*, void> cb);
    [DllImport(Lib)] private static extern int rtcSetDataChannelCallback(int pc, delegate* unmanaged[Cdecl]<int, int, void*, void> cb);
    [DllImport(Lib)] private static extern int rtcSetRemoteDescription(int pc, byte* sdp, byte* type);
    [DllImport(Lib)] private static extern int rtcAddRemoteCandidate(int pc, byte* cand, byte* mid);
    [DllImport(Lib)] private static extern int rtcSetOpenCallback(int id, delegate* unmanaged[Cdecl]<int, void*, void> cb);
    [DllImport(Lib)] private static extern int rtcSetClosedCallback(int id, delegate* unmanaged[Cdecl]<int, void*, void> cb);
    [DllImport(Lib)] private static extern int rtcSetMessageCallback(int id, delegate* unmanaged[Cdecl]<int, byte*, int, void*, void> cb);
    [DllImport(Lib)] private static extern int rtcSendMessage(int id, byte* data, int size);
    [DllImport(Lib)] private static extern int rtcGetSelectedCandidatePair(int pc, byte* local, int localSize, byte* remote, int remoteSize);

    private static Direct? _me;
    private readonly Action<JsonObject> _signal;
    private readonly Action<string> _onText;
    private readonly object _sendLock = new();
    private int _pc = -1, _dc = -1;
    private volatile bool _open, _closed;

    /// <summary>The link is up and can carry the session.</summary>
    public bool IsOpen => _open && !_closed;

    private Direct(Action<JsonObject> signal, Action<string> onText) { _signal = signal; _onText = onText; }

    /// <summary>Answer the viewer's offer. Null when this build has no direct connections, or the offer is no good.</summary>
    public static Direct? Accept(string sdp, JsonArray? ice, Action<JsonObject> signal, Action<string> onText)
    {
        if (_me is not null || sdp.Length is < 20 or > 60000) return null;
        var d = new Direct(signal, onText);
        _me = d;
        try { return d.Open(sdp, IceUrls(ice)) ? d : null; }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException) { Program.Log("direct connection: not in this build"); return null; }
    }

    private bool Open(string sdp, List<string> servers)
    {
        var mem = new List<nint>();
        try
        {
            byte** list = stackalloc byte*[Math.Max(1, servers.Count)];
            for (int i = 0; i < servers.Count; i++) { nint p = Marshal.StringToCoTaskMemUTF8(servers[i]); mem.Add(p); list[i] = (byte*)p; }
            var c = new Config { IceServers = list, IceServersCount = servers.Count };
            _pc = rtcCreatePeerConnection(&c);
            if (_pc < 0) { Program.Log("direct connection: could not be created (" + _pc + ")"); return false; }
            rtcSetLocalDescriptionCallback(_pc, &OnDescription);
            rtcSetLocalCandidateCallback(_pc, &OnCandidate);
            rtcSetStateChangeCallback(_pc, &OnState);
            rtcSetDataChannelCallback(_pc, &OnDataChannel);
            int r = WithUtf8(sdp, "offer", (a, b) => rtcSetRemoteDescription(_pc, (byte*)a, (byte*)b));   // the answer follows by itself
            if (r < 0) { Program.Log("direct connection: the offer was refused (" + r + ")"); Close(); return false; }
            return true;
        }
        finally { foreach (var p in mem) Marshal.FreeCoTaskMem(p); }
    }

    /// <summary>One of the viewer's addresses. A browser hides its local address behind a name (xyz.local), looked up by the library.</summary>
    public void AddCandidate(string cand, string mid)
    {
        if (_closed || _pc < 0 || cand.Length is 0 or > 1000 || mid.Length > 64) return;
        WithUtf8(cand, mid, (a, b) => rtcAddRemoteCandidate(_pc, (byte*)a, (byte*)b));
    }

    public bool SendText(string json)
    {
        if (!IsOpen) return false;
        return Check(WithUtf8(json, "", (a, _) => { lock (_sendLock) return rtcSendMessage(_dc, (byte*)a, -1); }));
    }

    public bool SendBinary(byte[] data)
    {
        if (!IsOpen) return false;
        lock (_sendLock)
        {
            var part = new byte[Math.Min(data.Length, Chunk) + 1];
            for (int at = 0; at < data.Length;)
            {
                int n = Math.Min(Chunk, data.Length - at);
                part[0] = (byte)(at + n == data.Length ? 1 : 0);
                Buffer.BlockCopy(data, at, part, 1, n);
                int r;
                fixed (byte* p = part) r = rtcSendMessage(_dc, p, n + 1);
                if (!Check(r)) return false;
                at += n;
            }
        }
        return true;
    }

    private bool Check(int r)
    {
        if (r >= 0) return true;
        _closed = true;
        return false;
    }

    /// <summary>Give the link up (for good: the rest of the session uses the relay).</summary>
    public void Close()
    {
        _closed = true;
        int pc = Interlocked.Exchange(ref _pc, -1);
        // not on this thread: it waits for the library's running callbacks, and this may be one of them
        if (pc >= 0) ThreadPool.QueueUserWorkItem(_ => { try { rtcDeletePeerConnection(pc); } catch (Exception) { } });
    }

    /// <summary>How the two sides found each other (no addresses: it goes to the event log).</summary>
    private string Route()
    {
        byte* a = stackalloc byte[512]; byte* b = stackalloc byte[512];
        if (_pc < 0 || rtcGetSelectedCandidatePair(_pc, a, 512, b, 512) < 0) return "unknown route";
        string both = Text(a) + " " + Text(b);
        return both.Contains("typ relay", StringComparison.Ordinal) ? "over a TURN server"
             : both.Contains("typ srflx", StringComparison.Ordinal) || both.Contains("typ prflx", StringComparison.Ordinal) ? "across networks" : "on the local network";
    }

    /// <summary>The session's STUN / TURN servers as the library takes them (stun:host:port, turn:user:password@host:port; UDP only).</summary>
    private static List<string> IceUrls(JsonArray? ice)
    {
        var o = new List<string>();
        if (ice is null) return o;
        foreach (var n in ice)
        {
            if (n is not JsonObject s || s["urls"] is not JsonArray urls) continue;
            string user = Program.Str(s, "username", 500), pass = Program.Str(s, "credential", 500);
            foreach (var x in urls)
            {
                if (o.Count >= 4 || x is not JsonValue v || !v.TryGetValue(out string? u) || u.Length > 300) continue;
                if (u.StartsWith("stun:", StringComparison.Ordinal)) o.Add(u);
                else if (u.StartsWith("turn:", StringComparison.Ordinal) && user.Length > 0 && !u.Contains("transport=tcp", StringComparison.Ordinal))
                    o.Add("turn:" + Uri.EscapeDataString(user) + ":" + Uri.EscapeDataString(pass) + "@" + u[5..]);
            }
        }
        return o;
    }

    private static int WithUtf8(string a, string b, Func<nint, nint, int> f)
    {
        nint pa = Marshal.StringToCoTaskMemUTF8(a), pb = Marshal.StringToCoTaskMemUTF8(b);
        try { return f(pa, pb); }
        finally { Marshal.FreeCoTaskMem(pa); Marshal.FreeCoTaskMem(pb); }
    }

    private static string Text(byte* p) => p == null ? "" : Marshal.PtrToStringUTF8((nint)p) ?? "";

    // ── callbacks (on the library's threads; nothing may be thrown out of them) ──────────────────────────────

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnDescription(int pc, byte* sdp, byte* type, void* ptr)
    {
        try { if (Text(type) == "answer") _me?._signal(new JsonObject { ["t"] = "rtc-answer", ["sdp"] = Text(sdp) }); }
        catch (Exception) { }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnCandidate(int pc, byte* cand, byte* mid, void* ptr)
    {
        try { _me?._signal(new JsonObject { ["t"] = "rtc-ice", ["cand"] = Text(cand), ["mid"] = Text(mid) }); }
        catch (Exception) { }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnState(int pc, int state, void* ptr)
    {
        try { if (state >= 4 && _me is { } d) d._closed = true; }   // failed, closed
        catch (Exception) { }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnDataChannel(int pc, int dc, void* ptr)
    {
        try
        {
            if (_me is not { } d || d._dc >= 0) return;
            d._dc = dc;
            rtcSetClosedCallback(dc, &OnClosed);
            rtcSetMessageCallback(dc, &OnMessage);
            rtcSetOpenCallback(dc, &OnOpen);
        }
        catch (Exception) { }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnOpen(int id, void* ptr)
    {
        try
        {
            if (_me is not { } d || d._dc != id || d._open) return;
            Program.Log("direct connection: up, " + d.Route());
            d._open = true;
        }
        catch (Exception) { }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnClosed(int id, void* ptr)
    {
        try { if (_me is { } d && d._dc == id) d._closed = true; }
        catch (Exception) { }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnMessage(int id, byte* data, int size, void* ptr)
    {
        try { if (size < 0 && size > -70000 && _me is { } d && d._dc == id) d._onText(Text(data)); }   // text: negative size, ends with a 0
        catch (Exception) { }
    }
}
