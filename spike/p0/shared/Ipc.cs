// P0 spike: the protocol between the desktop app and the SYSTEM service.
// One request per connection: a single JSON line in, a single JSON line out.
// The service accepts only the fixed commands below; nothing carries a path or a command line.
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace ItInv.P0;

public static class Ipc
{
    public const string PipeName = "itinv-agent-p0";
    public const int MaxLine = 4096;
    public static readonly string[] Commands = ["hello", "whoami", "sync", "flushdns"];

    public static async Task<string?> ReadLineAsync(PipeStream s, CancellationToken ct)
    {
        var buf = new byte[1];
        var ms = new MemoryStream();
        while (ms.Length < MaxLine)
        {
            int n = await s.ReadAsync(buf, ct);
            if (n == 0) break;
            if (buf[0] == (byte)'\n') return Encoding.UTF8.GetString(ms.ToArray());
            ms.WriteByte(buf[0]);
        }
        return null;   // too long or closed early
    }

    public static async Task WriteLineAsync(PipeStream s, object value, CancellationToken ct)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value);
        await s.WriteAsync(bytes, ct);
        await s.WriteAsync("\n"u8.ToArray(), ct);
        await s.FlushAsync(ct);
    }
}

public static class PipeNative
{
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeClientSessionId(IntPtr pipe, out uint sessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref uint size);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    /// <summary>Full path of a process's exe, or null (PROCESS_QUERY_LIMITED_INFORMATION is enough).</summary>
    public static string? ProcessPath(uint pid)
    {
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            uint size = (uint)sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, (int)size) : null;
        }
        finally { CloseHandle(h); }
    }
}
