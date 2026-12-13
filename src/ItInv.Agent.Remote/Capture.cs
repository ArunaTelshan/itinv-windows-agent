using System.Runtime.InteropServices;

namespace ItInv.Agent.Remote;

/// <summary>A monitor as Windows places it on the desktop (physical pixels).</summary>
internal readonly record struct Monitor(int Index, string Name, int Left, int Top, int Width, int Height);

/// <summary>
/// One monitor through DXGI Desktop Duplication: each frame's changed areas (and window moves) are copied into the
/// encoder's mirror of the screen, with the pointer's position and shape. The thread that uses it must be on the input
/// desktop (<see cref="Native.InputDesktop"/>); when Windows switches desktops (lock screen, sign-in, UAC) the
/// duplication stops working (<see cref="Next"/> returns -1) and is opened again on the new desktop.
/// </summary>
internal sealed unsafe class Capture : IDisposable
{
    private static readonly Guid IidFactory1 = new("770aae78-f26f-4dba-a829-253c83d1b387");
    private static readonly Guid IidOutput1 = new("00cddea8-939b-4b83-a340-a685226666cc");
    private static readonly Guid IidTexture2D = new("6f15aaf2-d208-4e89-9ab4-489535d34f9c");
    private const int WaitTimeout = unchecked((int)0x887A0027);
    private const int NotFound = unchecked((int)0x887A0002);
    private const int MetaSize = 1 << 20;

    [StructLayout(LayoutKind.Sequential)] private struct FrameInfo { public long LastPresent, LastMouse; public uint Accumulated; public int Coalesced, Masked, PX, PY, PVisible; public uint MetaSize, ShapeSize; }
    [StructLayout(LayoutKind.Sequential)] private struct TexDesc { public uint Width, Height, Mip, Array, Format, SCount, SQuality, Usage, Bind, Cpu, Misc; }
    [StructLayout(LayoutKind.Sequential)] private struct Mapped { public byte* Data; public uint RowPitch, DepthPitch; }
    [StructLayout(LayoutKind.Sequential)] private struct OutputDesc { public fixed char Name[32]; public int L, T, R, B, Attached, Rotation; public nint Monitor; }
    [StructLayout(LayoutKind.Sequential)] private struct DuplDesc { public uint Width, Height, RefreshNum, RefreshDen, Format, Scanline, Scaling, Rotation, InSystemMemory; }
    [StructLayout(LayoutKind.Sequential)] private struct ShapeInfo { public uint Type, Width, Height, Pitch; public int HotX, HotY; }

    private void* _dev, _ctx, _dup, _stg;
    private bool _first;
    private readonly byte* _meta = (byte*)NativeMemory.Alloc(MetaSize);
    private byte* _shape;
    private uint _shapeSize;

    public int Width { get; private set; }
    public int Height { get; private set; }
    public int Left { get; private set; }
    public int Top { get; private set; }
    public bool IsOpen => _dup != null;
    public string LastError { get; private set; } = "";

    /// <summary>The monitors on the desktop, in DXGI order.</summary>
    public static List<Monitor> Monitors()
    {
        var list = new List<Monitor>();
        void* fac = null;
        Guid gf = IidFactory1;
        if (Native.CreateDXGIFactory1(&gf, &fac) < 0) return list;
        try
        {
            foreach (var (_, _, d) in Outputs(fac))
            {
                var c = d;
                list.Add(new Monitor(list.Count, new string(c.Name), c.L, c.T, c.R - c.L, c.B - c.T));
            }
        }
        finally { Com.Release(ref fac); }
        return list;
    }

    /// <summary>The attached outputs: adapter number, output number, description.</summary>
    private static List<(uint Adapter, uint Output, OutputDesc Desc)> Outputs(void* fac)
    {
        var list = new List<(uint, uint, OutputDesc)>();
        for (uint a = 0; a < 16; a++)
        {
            void* ad = null;
            if (((delegate* unmanaged[Stdcall]<void*, uint, void**, int>)Com.Fn(fac, 12))(fac, a, &ad) < 0) break;   // EnumAdapters1
            for (uint o = 0; o < 16; o++)
            {
                void* op = null;
                if (((delegate* unmanaged[Stdcall]<void*, uint, void**, int>)Com.Fn(ad, 7))(ad, o, &op) < 0) break;   // EnumOutputs
                OutputDesc d;
                ((delegate* unmanaged[Stdcall]<void*, OutputDesc*, int>)Com.Fn(op, 7))(op, &d);                          // GetDesc
                if (d.Attached != 0) list.Add((a, o, d));
                Com.Release(ref op);
            }
            Com.Release(ref ad);
        }
        return list;
    }

    /// <summary>Start duplicating monitor <paramref name="index"/> on the current input desktop.</summary>
    public bool Open(int index)
    {
        Close();
        void* fac = null, ad = null, op = null, op1 = null;
        try
        {
            Guid gf = IidFactory1;
            if (Native.CreateDXGIFactory1(&gf, &fac) < 0) { LastError = "no DXGI"; return false; }
            var outs = Outputs(fac);
            if (index < 0 || index >= outs.Count) { LastError = "no monitor " + index; return false; }
            var (ai, oi, found) = outs[index];
            if (((delegate* unmanaged[Stdcall]<void*, uint, void**, int>)Com.Fn(fac, 12))(fac, ai, &ad) < 0
                || ((delegate* unmanaged[Stdcall]<void*, uint, void**, int>)Com.Fn(ad, 7))(ad, oi, &op) < 0) { LastError = "monitor " + index + " went away"; return false; }
            Guid go = IidOutput1;
            if (((delegate* unmanaged[Stdcall]<void*, Guid*, void**, int>)Com.Fn(op, 0))(op, &go, &op1) < 0) { LastError = "IDXGIOutput1 not available"; return false; }
            void* dev = null, ctx = null; int level;
            int hr = Native.D3D11CreateDevice(ad, 0, 0, 0x20, null, 0, 7, &dev, &level, &ctx);
            if (hr < 0) { LastError = "D3D11CreateDevice 0x" + hr.ToString("X8"); return false; }
            _dev = dev; _ctx = ctx;
            void* dup = null;
            hr = ((delegate* unmanaged[Stdcall]<void*, void*, void**, int>)Com.Fn(op1, 22))(op1, _dev, &dup);              // DuplicateOutput
            if (hr < 0) { LastError = "DuplicateOutput 0x" + hr.ToString("X8"); Close(); return false; }
            _dup = dup;
            DuplDesc dd;
            ((delegate* unmanaged[Stdcall]<void*, DuplDesc*, void>)Com.Fn(_dup, 7))(_dup, &dd);                            // GetDesc
            Width = (int)dd.Width; Height = (int)dd.Height; Left = found.L; Top = found.T;
            _first = true;
            LastError = "";
            return true;
        }
        finally { Com.Release(ref op1); Com.Release(ref op); Com.Release(ref ad); Com.Release(ref fac); }
    }

    public void Close()
    {
        Com.Release(ref _stg); Com.Release(ref _dup); Com.Release(ref _ctx); Com.Release(ref _dev);
    }

    /// <summary>Wait up to <paramref name="ms"/> for a frame and copy its changes into the encoder. 1 = a frame, 0 = nothing new, -1 = lost (open again).</summary>
    public int Next(uint ms, Encoder enc)
    {
        if (_dup == null) return -1;
        FrameInfo fi; void* res = null;
        int hr = ((delegate* unmanaged[Stdcall]<void*, uint, FrameInfo*, void**, int>)Com.Fn(_dup, 8))(_dup, ms, &fi, &res);  // AcquireNextFrame
        if (hr == WaitTimeout) return 0;
        if (hr < 0) { LastError = "AcquireNextFrame 0x" + hr.ToString("X8"); return -1; }
        try
        {
            if (fi.LastMouse != 0) enc.SetPointer(fi.PX, fi.PY, fi.PVisible != 0);
            if (fi.ShapeSize > 0) ReadShape(fi.ShapeSize, enc);
            if (fi.LastPresent == 0) return 1;            // only the pointer moved

            void* tex = null;
            Guid gt = IidTexture2D;
            if (((delegate* unmanaged[Stdcall]<void*, Guid*, void**, int>)Com.Fn(res, 0))(res, &gt, &tex) < 0) { LastError = "no texture"; return -1; }
            try
            {
                if (_stg == null)
                {
                    TexDesc d;
                    ((delegate* unmanaged[Stdcall]<void*, TexDesc*, void>)Com.Fn(tex, 10))(tex, &d);
                    if ((int)d.Width != Width || (int)d.Height != Height) { LastError = "screen size changed"; return -1; }
                    var sd = d; sd.Mip = 1; sd.Array = 1; sd.SCount = 1; sd.SQuality = 0; sd.Usage = 3; sd.Bind = 0; sd.Cpu = 0x20000; sd.Misc = 0;
                    void* stg = null;
                    hr = ((delegate* unmanaged[Stdcall]<void*, TexDesc*, void*, void**, int>)Com.Fn(_dev, 5))(_dev, &sd, null, &stg);   // CreateTexture2D
                    if (hr < 0) { LastError = "CreateTexture2D 0x" + hr.ToString("X8"); return -1; }
                    _stg = stg;
                }
                ((delegate* unmanaged[Stdcall]<void*, void*, void*, void>)Com.Fn(_ctx, 47))(_ctx, _stg, tex);                // CopyResource
            }
            finally { Com.Release(ref tex); }

            Mapped m;
            hr = ((delegate* unmanaged[Stdcall]<void*, void*, uint, uint, uint, Mapped*, int>)Com.Fn(_ctx, 14))(_ctx, _stg, 0, 1, 0, &m);   // Map READ
            if (hr < 0) { LastError = "Map 0x" + hr.ToString("X8"); return -1; }
            try
            {
                if (_first) { enc.CopyIn(m.Data, (int)m.RowPitch, 0, 0, Width, Height); _first = false; }
                else if (fi.MetaSize > 0)
                {
                    uint need = 0;
                    // window moves first (the viewer copies inside what it shows), then the changed areas
                    if (((delegate* unmanaged[Stdcall]<void*, uint, void*, uint*, int>)Com.Fn(_dup, 10))(_dup, MetaSize, _meta, &need) >= 0)
                        for (int i = 0; i < need / 24; i++)
                        {
                            int* p = (int*)(_meta + i * 24);
                            enc.Move(p[0], p[1], p[2], p[3], p[4] - p[2], p[5] - p[3]);
                            enc.CopyIn(m.Data, (int)m.RowPitch, p[2], p[3], p[4], p[5]);
                        }
                    if (((delegate* unmanaged[Stdcall]<void*, uint, void*, uint*, int>)Com.Fn(_dup, 9))(_dup, MetaSize, _meta, &need) >= 0)
                        for (int i = 0; i < need / 16; i++)
                        {
                            int* p = (int*)(_meta + i * 16);
                            enc.CopyIn(m.Data, (int)m.RowPitch, p[0], p[1], p[2], p[3]);
                        }
                }
            }
            finally { ((delegate* unmanaged[Stdcall]<void*, void*, uint, void>)Com.Fn(_ctx, 15))(_ctx, _stg, 0); }   // Unmap
            return 1;
        }
        finally
        {
            ((delegate* unmanaged[Stdcall]<void*, int>)Com.Fn(_dup, 14))(_dup);                                              // ReleaseFrame
            Com.Release(ref res);
        }
    }

    /// <summary>The pointer's new shape, as RGBA for the viewer (monochrome and masked shapes approximated).</summary>
    private void ReadShape(uint size, Encoder enc)
    {
        if (size > 4 << 20) return;
        if (_shapeSize < size) { NativeMemory.Free(_shape); _shape = (byte*)NativeMemory.Alloc(size); _shapeSize = size; }
        uint need; ShapeInfo si;
        if (((delegate* unmanaged[Stdcall]<void*, uint, void*, uint*, ShapeInfo*, int>)Com.Fn(_dup, 11))(_dup, _shapeSize, _shape, &need, &si) < 0) return;
        int w = (int)si.Width, h = si.Type == 1 ? (int)si.Height / 2 : (int)si.Height, pitch = (int)si.Pitch;
        if (w <= 0 || h <= 0 || w > 256 || h > 256) return;
        var rgba = new byte[w * h * 4];
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++)
            {
                int o = (y * w + x) * 4;
                if (si.Type == 1)
                {
                    // monochrome: AND mask on top, XOR mask below
                    int bit = 0x80 >> (x & 7);
                    bool and = (_shape[y * pitch + x / 8] & bit) != 0, xor = (_shape[(y + h) * pitch + x / 8] & bit) != 0;
                    if (and && !xor) continue;                                   // transparent
                    byte v = (byte)(!and && xor ? 255 : 0);                      // white, or black (also for "invert")
                    rgba[o] = v; rgba[o + 1] = v; rgba[o + 2] = v; rgba[o + 3] = 255;
                }
                else
                {
                    byte* p = _shape + y * pitch + x * 4;
                    if (si.Type == 2) { rgba[o] = p[2]; rgba[o + 1] = p[1]; rgba[o + 2] = p[0]; rgba[o + 3] = p[3]; }
                    else if (p[3] == 0) { rgba[o] = p[2]; rgba[o + 1] = p[1]; rgba[o + 2] = p[0]; rgba[o + 3] = 255; }   // masked colour: replace
                    else if ((p[0] | p[1] | p[2]) != 0) { rgba[o + 3] = 255; }                                              // XOR: shown black
                }
            }
        enc.SetShape(rgba, w, h, si.HotX, si.HotY);
    }

    public void Dispose()
    {
        Close();
        NativeMemory.Free(_meta);
        NativeMemory.Free(_shape);
        _shape = null;
    }
}
