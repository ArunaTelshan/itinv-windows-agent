using System.Text.Json.Nodes;

namespace ItInv.Agent.Remote;

/// <summary>
/// The technician's mouse and keyboard, from the viewer (small JSON text messages), played on this PC with SendInput.
/// Must run on a thread attached to the input desktop, like the capture. Keys arrive as scan codes (the browser's
/// KeyboardEvent.code mapped in the viewer), so this PC's own keyboard layout applies, as with RDP.
///   {"t":"m","x":..,"y":..}                       move (pixels of the monitor being shown)
///   {"t":"b","b":0|1|2,"d":true|false,"x","y"}    button left / middle / right, down or up
///   {"t":"w","d":-120,"h":false,"x","y"}          wheel (h = horizontal)
///   {"t":"k","s":scan,"e":extended,"d":down}
/// </summary>
internal static unsafe class Input
{
    private const uint Move = 0x1, LeftDown = 0x2, LeftUp = 0x4, RightDown = 0x8, RightUp = 0x10, MiddleDown = 0x20, MiddleUp = 0x40,
        Wheel = 0x800, HWheel = 0x1000, VirtualDesk = 0x4000, Absolute = 0x8000;
    private const uint KeyExtended = 0x1, KeyUp = 0x2, KeyScan = 0x8;
    private static readonly HashSet<int> Down = [];

    public static void Apply(JsonObject m, Capture cap)
    {
        string t = Str(m, "t");
        switch (t)
        {
            case "m":
                Mouse(m, cap, Move, 0);
                break;
            case "b":
                bool d = Bool(m, "d");
                uint f = Int(m, "b") switch { 1 => d ? MiddleDown : MiddleUp, 2 => d ? RightDown : RightUp, _ => d ? LeftDown : LeftUp };
                Mouse(m, cap, Move | f, 0);
                break;
            case "w":
                int delta = Math.Clamp(Int(m, "d"), -1200, 1200);
                Mouse(m, cap, Move | (Bool(m, "h") ? HWheel : Wheel), (uint)delta);
                break;
            case "k":
                int scan = Int(m, "s");
                if (scan <= 0 || scan > 0x7F) return;
                bool down = Bool(m, "d"), ext = Bool(m, "e");
                Key((ushort)scan, ext, down);
                break;
        }
    }

    private static void Mouse(JsonObject m, Capture cap, uint flags, uint data)
    {
        int x = Math.Clamp(Int(m, "x"), 0, Math.Max(0, cap.Width - 1)), y = Math.Clamp(Int(m, "y"), 0, Math.Max(0, cap.Height - 1));
        int vx = Native.GetSystemMetrics(76), vy = Native.GetSystemMetrics(77), vw = Native.GetSystemMetrics(78), vh = Native.GetSystemMetrics(79);
        if (vw <= 1 || vh <= 1) return;
        var i = new Native.Input { Type = 0 };
        i.U.Mouse.Dx = (int)Math.Round((cap.Left + x - vx) * 65535.0 / (vw - 1));
        i.U.Mouse.Dy = (int)Math.Round((cap.Top + y - vy) * 65535.0 / (vh - 1));
        i.U.Mouse.Data = data;
        i.U.Mouse.Flags = flags | Absolute | VirtualDesk;
        Native.SendInput(1, &i, sizeof(Native.Input));
    }

    private static void Key(ushort scan, bool ext, bool down)
    {
        var i = new Native.Input { Type = 1 };
        i.U.Key.Scan = scan;
        i.U.Key.Flags = KeyScan | (ext ? KeyExtended : 0) | (down ? 0 : KeyUp);
        Native.SendInput(1, &i, sizeof(Native.Input));
        int id = scan | (ext ? 0x100 : 0);
        if (down) Down.Add(id); else Down.Remove(id);
    }

    /// <summary>Let go of every key the technician still holds (the viewer went away mid-press).</summary>
    public static void ReleaseAll()
    {
        foreach (int id in Down.ToArray()) Key((ushort)(id & 0xFF), (id & 0x100) != 0, false);
    }

    /// <summary>Ctrl+Alt+Del. Windows allows it from a service only when the SoftwareSASGeneration policy says so.</summary>
    public static void SecureAttention() => Native.SendSAS(0);

    private static string Str(JsonObject m, string k) => m[k] is JsonValue v && v.TryGetValue(out string? s) ? s : "";
    private static bool Bool(JsonObject m, string k) => m[k] is JsonValue v && v.TryGetValue(out bool b) && b;
    private static int Int(JsonObject m, string k)
    {
        if (m[k] is not JsonValue v) return 0;
        if (v.TryGetValue(out int i)) return i;
        return v.TryGetValue(out double d) && double.IsFinite(d) ? (int)Math.Clamp(d, int.MinValue, int.MaxValue) : 0;
    }
}
