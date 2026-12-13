using System.Runtime.InteropServices;
using System.Text.Json.Nodes;

namespace ItInv.Agent.App;

/// <summary>
/// While IT is connected for remote support: the person's wallpaper and the window animations are switched off, the
/// way Remote Desktop does on a slow link - a photo behind moving windows, fading menus and window contents shown while
/// dragging are the most expensive things to send. Everything goes back exactly as it was when the session ends.
///
/// The changes are made for this sign-in only (never written to the person's profile: no SPIF_UPDATEINIFILE), so even
/// if the app were to stop without putting them back, signing out and in again does. What was there before is also
/// kept in a small file, and a later remote support start puts it back first.
/// </summary>
internal static class VisualFx
{
    private const uint SendChange = 0x02;
    private const uint GetWallpaper = 0x0073, SetWallpaper = 0x0014;
    private const uint GetDragFull = 0x0026, SetDragFull = 0x0025;

    // on/off settings read and written as a BOOL through pvParam: (get, set)
    private static readonly (string Name, uint Get, uint Set)[] Flags =
    [
        ("menu", 0x1002, 0x1003),        // menu fade / slide
        ("combo", 0x1004, 0x1005),       // drop-down lists slide open
        ("listscroll", 0x1006, 0x1007),  // smooth scrolling in lists
        ("tooltip", 0x1016, 0x1017),     // tooltips fade
        ("cursorshadow", 0x101A, 0x101B),
        ("dropshadow", 0x1024, 0x1025),  // shadows under windows
        ("clientanim", 0x1042, 0x1043),  // animations inside windows
    ];

    private static readonly object Gate = new();
    private static JsonObject? _saved;   // what the PC had; null while not changed

    private static string Store => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IT Inventory Agent", "remote-fx.json");

    /// <summary>Simplify (true) or put everything back (false). Safe to call again and again.</summary>
    public static void Set(bool simplify)
    {
        lock (Gate)
        {
            try
            {
                if (simplify) { if (_saved is null) Simplify(); }
                else Restore();
            }
            catch (Exception e) { Log.Error("visual effects", e); }
        }
    }

    /// <summary>Left over from a session that ended without putting things back: put them back now.</summary>
    public static void RestoreLeftover()
    {
        lock (Gate)
        {
            try
            {
                if (_saved is not null || !System.IO.File.Exists(Store)) return;
                _saved = JsonNode.Parse(System.IO.File.ReadAllText(Store)) as JsonObject;
                Restore();
            }
            catch (Exception e) { Log.Error("visual effects", e); try { System.IO.File.Delete(Store); } catch (Exception) { } }
        }
    }

    private static void Simplify()
    {
        var s = new JsonObject { ["wallpaper"] = ReadWallpaper(), ["dragfull"] = ReadBool(GetDragFull), ["minmax"] = ReadMinAnimate() };
        foreach (var (name, get, _) in Flags) s[name] = ReadBool(get);
        Directory.CreateDirectory(Path.GetDirectoryName(Store)!);
        System.IO.File.WriteAllText(Store, s.ToJsonString());
        _saved = s;

        SetString(SetWallpaper, "");                       // a plain colour instead of the picture
        Spi(SetDragFull, 0, 0);                            // an outline while dragging a window
        WriteMinAnimate(false);                            // no minimise / maximise animation
        foreach (var (_, _, set) in Flags) Spi(set, 0, 0); // pvParam FALSE
    }

    private static void Restore()
    {
        var s = _saved;
        if (s is null) return;
        if (s["wallpaper"] is JsonValue w && w.TryGetValue(out string? path) && path is not null) SetString(SetWallpaper, path);
        if (s["dragfull"] is JsonValue d && d.TryGetValue(out bool dragFull)) Spi(SetDragFull, dragFull ? 1u : 0u, 0);
        if (s["minmax"] is JsonValue a && a.TryGetValue(out bool minMax)) WriteMinAnimate(minMax);
        foreach (var (name, _, set) in Flags)
            if (s[name] is JsonValue v && v.TryGetValue(out bool on)) Spi(set, 0, on ? 1 : 0);
        _saved = null;
        try { System.IO.File.Delete(Store); } catch (Exception) { }
    }

    private static string ReadWallpaper()
    {
        nint buf = Marshal.AllocHGlobal(2048 * 2);
        try { return SystemParametersInfoW(GetWallpaper, 2048, buf, 0) != 0 ? Marshal.PtrToStringUni(buf) ?? "" : ""; }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static bool ReadBool(uint get)
    {
        nint buf = Marshal.AllocHGlobal(4);
        try { Marshal.WriteInt32(buf, 0); SystemParametersInfoW(get, 0, buf, 0); return Marshal.ReadInt32(buf) != 0; }
        finally { Marshal.FreeHGlobal(buf); }
    }

    // ANIMATIONINFO { UINT cbSize; int iMinAnimate; }
    private static bool ReadMinAnimate()
    {
        nint buf = Marshal.AllocHGlobal(8);
        try { Marshal.WriteInt32(buf, 8); Marshal.WriteInt32(buf, 4, 0); SystemParametersInfoW(0x0048, 8, buf, 0); return Marshal.ReadInt32(buf, 4) != 0; }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static void WriteMinAnimate(bool on)
    {
        nint buf = Marshal.AllocHGlobal(8);
        try { Marshal.WriteInt32(buf, 8); Marshal.WriteInt32(buf, 4, on ? 1 : 0); SystemParametersInfoW(0x0049, 8, buf, SendChange); }
        finally { Marshal.FreeHGlobal(buf); }
    }

    private static void SetString(uint action, string value)
    {
        nint p = Marshal.StringToHGlobalUni(value);
        try { SystemParametersInfoW(action, 0, p, SendChange); }
        finally { Marshal.FreeHGlobal(p); }
    }

    private static void Spi(uint action, uint ui, nint pv) => SystemParametersInfoW(action, ui, pv, SendChange);

    [DllImport("user32.dll")]
    private static extern int SystemParametersInfoW(uint action, uint uiParam, nint pvParam, uint winIni);
}
