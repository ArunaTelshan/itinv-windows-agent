// P0 spike: the protocol between the desktop app and the SYSTEM service.
// One request per connection: a single JSON line in, a single JSON line out.
// The service accepts only the fixed commands below; nothing carries a path or a command line.
// JSON goes through JsonNode (no reflection) and P/Invoke uses plain char buffers, so both sides can be published with Native AOT.
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;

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

    public static async Task WriteLineAsync(PipeStream s, JsonObject value, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(value.ToJsonString() + "\n");
        await s.WriteAsync(bytes, ct);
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

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool GetNamedPipeClientComputerName(IntPtr pipe, [Out] char[] name, uint sizeBytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, [Out] char[] name, ref uint size);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008, TOKEN_DUPLICATE = 0x0002;

    /// <summary>Full path of a process's exe, or null.</summary>
    public static string? ProcessPath(uint pid)
    {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var buf = new char[1024];
            uint size = (uint)buf.Length;
            return QueryFullProcessImageName(h, 0, buf, ref size) ? new string(buf, 0, (int)size) : null;
        }
        finally { CloseHandle(h); }
    }

    /// <summary>The account a process runs as (SID, name), read from its token; null when it can't be read.</summary>
    public static (string Sid, string Name)? ProcessUser(uint pid)
    {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            if (!OpenProcessToken(h, TOKEN_QUERY | TOKEN_DUPLICATE, out IntPtr t)) return null;
            try
            {
                using var id = new WindowsIdentity(t);
                if (id.User is null) return null;
                string name;
                try { name = id.Name; } catch (SystemException) { name = id.User.Value; }
                return (id.User.Value, name);
            }
            finally { CloseHandle(t); }
        }
        finally { CloseHandle(h); }
    }

    /// <summary>True when the client is on another computer (Windows then knows its computer name).</summary>
    public static bool IsRemoteClient(IntPtr pipe)
    {
        var buf = new char[256];
        return GetNamedPipeClientComputerName(pipe, buf, (uint)buf.Length * 2);
    }
}
