using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace ItInv.Agent.Service;

/// <summary>
/// Windows sessions for remote support: which session has the PC's own screen and keyboard (the console), who is
/// signed in there and whether it is locked; and starting a process there, either as SYSTEM (the remote helper, which
/// must see the lock screen and UAC) or as the signed-in person (the app's consent question, bar and chat).
/// </summary>
public static unsafe partial class SessionLauncher
{
    [LibraryImport("kernel32.dll")] private static partial uint WTSGetActiveConsoleSessionId();
    [LibraryImport("wtsapi32.dll", SetLastError = true)] private static partial int WTSQueryUserToken(uint session, nint* token);
    [LibraryImport("wtsapi32.dll", SetLastError = true)] private static partial int WTSQuerySessionInformationW(nint server, uint session, int cls, nint* buf, uint* bytes);
    [LibraryImport("wtsapi32.dll")] private static partial void WTSFreeMemory(nint mem);
    [LibraryImport("advapi32.dll", SetLastError = true)] private static partial int OpenProcessToken(nint process, uint access, nint* token);
    [LibraryImport("advapi32.dll", SetLastError = true)] private static partial int DuplicateTokenEx(nint token, uint access, nint attrs, int level, int type, nint* result);
    [LibraryImport("advapi32.dll", SetLastError = true)] private static partial int SetTokenInformation(nint token, int cls, void* info, uint len);
    [LibraryImport("advapi32.dll", SetLastError = true)]
    private static partial int CreateProcessAsUserW(nint token, char* app, char* cmd, nint pa, nint ta, int inherit, uint flags, void* env, char* dir, StartupInfo* si, ProcessInfo* pi);
    [LibraryImport("userenv.dll", SetLastError = true)] private static partial int CreateEnvironmentBlock(void** env, nint token, int inherit);
    [LibraryImport("userenv.dll")] private static partial int DestroyEnvironmentBlock(void* env);
    [LibraryImport("kernel32.dll")] private static partial int CloseHandle(nint h);
    [LibraryImport("kernel32.dll")] private static partial nint GetCurrentProcess();

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public int Cb; public nint Reserved, Desktop, Title;
        public int X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
        public short ShowWindow, Reserved2; public nint Reserved3, StdIn, StdOut, StdErr;
    }
    [StructLayout(LayoutKind.Sequential)] private struct ProcessInfo { public nint Process, Thread; public int Pid, Tid; }

    private const uint NoSession = 0xFFFFFFFF;
    private const uint CreateNoWindow = 0x08000000, UnicodeEnvironment = 0x400;
    private const int StartfUseStdHandles = 0x100;

    /// <summary>The session with the PC's own screen and keyboard (also the sign-in screen when nobody is signed in); null when none.</summary>
    public static uint? ConsoleSession()
    {
        uint s = WTSGetActiveConsoleSessionId();
        return s == NoSession ? null : s;
    }

    /// <summary>Who is signed in to a session (account SID and DOMAIN\name), or null when nobody is.</summary>
    public static (string Sid, string Name)? SignedIn(uint session)
    {
        nint tok;
        if (WTSQueryUserToken(session, &tok) == 0) return null;
        try
        {
            using var id = new WindowsIdentity(tok);
            return id.User is null ? null : (id.User.Value, id.Name);
        }
        finally { CloseHandle(tok); }
    }

    /// <summary>True when the session shows the lock screen (WTSSessionInfoEx flags; also true when it can't be told).</summary>
    public static bool Locked(uint session)
    {
        nint buf; uint bytes;
        if (WTSQuerySessionInformationW(0, session, 25, &buf, &bytes) == 0) return true;   // WTSSessionInfoEx
        try
        {
            if (bytes < 24 || Marshal.ReadInt32(buf) != 1) return true;
            // WTSINFOEXW: Level, then the level-1 data aligned to 8 (SessionId, SessionState, SessionFlags)
            int at = Marshal.ReadInt32(buf, 8) == session ? 8 : 4;
            int flags = Marshal.ReadInt32(buf, at + 8);
            return flags != 1;                       // 1 = WTS_SESSIONSTATE_UNLOCK
        }
        finally { WTSFreeMemory(buf); }
    }

    /// <summary>A running helper: its stdin (to write to), its stdout (to read), and its process id.</summary>
    public sealed record Helper(Stream StdIn, Stream StdOut, int Pid) : IDisposable
    {
        public void Dispose() { StdIn.Dispose(); StdOut.Dispose(); }
    }

    /// <summary>Start an exe as SYSTEM (this service's own account) in another session, with stdin/stdout pipes.</summary>
    public static Helper StartAsSystem(string exe, uint session)
    {
        nint own, tok;
        if (OpenProcessToken(GetCurrentProcess(), 0x0002 | 0x0008 | 0x0001 | 0x0080 | 0x0100, &own) == 0) throw Win32("OpenProcessToken");
        try
        {
            if (DuplicateTokenEx(own, 0x02000000, 0, 2, 1, &tok) == 0) throw Win32("DuplicateTokenEx");   // MAXIMUM_ALLOWED, impersonation, primary
        }
        finally { CloseHandle(own); }
        var toChild = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
        var fromChild = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);
        try
        {
            uint s = session;
            if (SetTokenInformation(tok, 12, &s, 4) == 0) throw Win32("SetTokenInformation(TokenSessionId)");
            var si = new StartupInfo
            {
                Cb = sizeof(StartupInfo), Flags = StartfUseStdHandles,
                StdIn = toChild.ClientSafePipeHandle.DangerousGetHandle(),
                StdOut = fromChild.ClientSafePipeHandle.DangerousGetHandle(),
                StdErr = fromChild.ClientSafePipeHandle.DangerousGetHandle(),
            };
            int pid = Create(tok, exe, "\"" + exe + "\"", ref si, inherit: true, env: null);
            toChild.DisposeLocalCopyOfClientHandle();
            fromChild.DisposeLocalCopyOfClientHandle();
            return new Helper(toChild, fromChild, pid);
        }
        catch
        {
            toChild.Dispose(); fromChild.Dispose();
            throw;
        }
        finally { CloseHandle(tok); }
    }

    /// <summary>Start an exe as the person signed in to a session (their own token and environment), on their desktop.</summary>
    public static int StartAsUser(string exe, string args, uint session)
    {
        nint user, tok;
        if (WTSQueryUserToken(session, &user) == 0) throw Win32("WTSQueryUserToken");
        try
        {
            if (DuplicateTokenEx(user, 0x02000000, 0, 2, 1, &tok) == 0) throw Win32("DuplicateTokenEx");
        }
        finally { CloseHandle(user); }
        void* env = null;
        try
        {
            if (CreateEnvironmentBlock(&env, tok, 0) == 0) env = null;
            var si = new StartupInfo { Cb = sizeof(StartupInfo) };
            return Create(tok, exe, "\"" + exe + "\" " + args, ref si, inherit: false, env: env);
        }
        finally
        {
            if (env != null) DestroyEnvironmentBlock(env);
            CloseHandle(tok);
        }
    }

    private static int Create(nint token, string exe, string commandLine, ref StartupInfo si, bool inherit, void* env)
    {
        var cmd = (commandLine + "\0").ToCharArray();          // CreateProcess may write to the command line
        string dir = Path.GetDirectoryName(exe) ?? AppContext.BaseDirectory;
        ProcessInfo pi;
        fixed (char* pExe = exe, pCmd = cmd, pDir = dir, pDesk = @"winsta0\default")
        {
            si.Desktop = (nint)pDesk;
            fixed (StartupInfo* psi = &si)
            {
                if (CreateProcessAsUserW(token, pExe, pCmd, 0, 0, inherit ? 1 : 0, CreateNoWindow | UnicodeEnvironment, env, pDir, psi, &pi) == 0)
                    throw Win32("CreateProcessAsUser");
            }
        }
        CloseHandle(pi.Thread);
        CloseHandle(pi.Process);
        return pi.Pid;
    }

    private static Exception Win32(string what) => new InvalidOperationException(what + " failed (" + Marshal.GetLastPInvokeError() + ")");
}
