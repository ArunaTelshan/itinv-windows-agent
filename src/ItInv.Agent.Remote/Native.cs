using System.Runtime.InteropServices;

namespace ItInv.Agent.Remote;

/// <summary>Windows calls (blittable only, so they work with Native AOT).</summary>
internal static unsafe partial class Native
{
    [LibraryImport("user32.dll")] internal static partial int SetProcessDpiAwarenessContext(nint value);
    [LibraryImport("user32.dll", SetLastError = true)] internal static partial nint OpenInputDesktop(uint flags, int inherit, uint access);
    [LibraryImport("user32.dll", SetLastError = true)] internal static partial int SetThreadDesktop(nint desktop);
    [LibraryImport("user32.dll")] internal static partial int CloseDesktop(nint desktop);
    [LibraryImport("user32.dll")] internal static partial int GetUserObjectInformationW(nint obj, int index, char* buf, int len, int* need);
    [LibraryImport("user32.dll", SetLastError = true)] internal static partial uint SendInput(uint count, Input* inputs, int size);
    [LibraryImport("user32.dll")] internal static partial int GetSystemMetrics(int index);
    [LibraryImport("sas.dll")] internal static partial void SendSAS(int asUser);
    [LibraryImport("dxgi.dll")] internal static partial int CreateDXGIFactory1(Guid* iid, void** factory);
    [LibraryImport("d3d11.dll")]
    internal static partial int D3D11CreateDevice(void* adapter, int driverType, nint software, uint flags, int* levels, uint count, uint sdk, void** device, int* level, void** context);

    internal const nint DpiPerMonitorV2 = -4;

    [StructLayout(LayoutKind.Sequential)] internal struct MouseInput { public int Dx, Dy; public uint Data, Flags, Time; public nuint Extra; }
    [StructLayout(LayoutKind.Sequential)] internal struct KeyInput { public ushort Vk, Scan; public uint Flags, Time; public nuint Extra; }
    [StructLayout(LayoutKind.Explicit)] internal struct InputUnion { [FieldOffset(0)] public MouseInput Mouse; [FieldOffset(0)] public KeyInput Key; }
    [StructLayout(LayoutKind.Sequential)] internal struct Input { public uint Type; public InputUnion U; }

    /// <summary>The desktop that gets the keyboard and mouse now (normal, lock screen / sign-in, UAC), and its name.</summary>
    internal static nint InputDesktop(out string name)
    {
        name = "";
        nint d = OpenInputDesktop(0, 0, 0x10000000);   // GENERIC_ALL
        if (d == 0) return 0;
        char* buf = stackalloc char[128];
        int need;
        if (GetUserObjectInformationW(d, 2, buf, 256, &need) != 0) name = new string(buf);   // UOI_NAME
        return d;
    }
}

/// <summary>Raw COM calls through the vtable (no interop types to generate).</summary>
internal static unsafe class Com
{
    public static void* Fn(void* obj, int slot) => (*(void***)obj)[slot];

    public static void Release(ref void* p)
    {
        if (p == null) return;
        ((delegate* unmanaged[Stdcall]<void*, uint>)Fn(p, 2))(p);
        p = null;
    }

    public static int QueryInterface(void* obj, Guid iid, void** result) =>
        ((delegate* unmanaged[Stdcall]<void*, Guid*, void**, int>)Fn(obj, 0))(obj, &iid, result);
}
