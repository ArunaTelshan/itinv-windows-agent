using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace ItInv.Agent.Service;

/// <summary>
/// Deleting files as the system in folders other people can write to, without the classic link tricks.
///
/// The danger: someone who can write to a folder the service cleans (their own %TEMP%, C:\Windows\Temp) swaps a
/// subfolder for a junction to C:\Windows\System32 between the moment the service looks and the moment it deletes,
/// so that the system deletes a file it was never meant to.
///
/// The defence, for every single item:
///  1. open it with FILE_FLAG_OPEN_REPARSE_POINT (a link is opened as itself, never followed) and DELETE access;
///  2. refuse it when it is a link (reparse point), or a file with other hard links;
///  3. ask Windows for the real, final path of what was opened: it must still be inside the real path of the folder
///     being cleaned (a junction anywhere on the way would put it elsewhere);
///  4. delete exactly that opened item, through its handle (FileDispositionInfo): a later swap of names changes nothing.
/// Folders found to be links are never entered and never removed. Files in use are skipped (they can't be opened).
/// </summary>
public static class SafeDelete
{
    private const uint DELETE = 0x00010000, FILE_READ_ATTRIBUTES = 0x80, SYNCHRONIZE = 0x00100000;
    private const uint FILE_SHARE_ALL = 0x7, OPEN_EXISTING = 3;
    private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000, FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
    private const uint ATTR_DIRECTORY = 0x10, ATTR_REPARSE_POINT = 0x400;
    private const int FileDispositionInfo = 4;

    [StructLayout(LayoutKind.Sequential)]
    private struct ByHandleFileInformation
    {
        public uint Attributes;
        public uint CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
        public uint VolumeSerial, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateFileW")]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out ByHandleFileInformation info);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "GetFinalPathNameByHandleW")]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, [Out] char[] path, uint size, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int infoClass, ref byte deleteFile, uint size);

    private static SafeFileHandle? Open(string path, uint access)
    {
        var name = path.StartsWith(@"\\", StringComparison.Ordinal) ? path : @"\\?\" + path;
        var h = CreateFile(name, access, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (h.IsInvalid) { h.Dispose(); return null; }
        return h;
    }

    /// <summary>The real path of what the handle opened (local drives only), or null.</summary>
    private static string? FinalPath(SafeFileHandle h)
    {
        var buf = new char[2048];
        uint n = GetFinalPathNameByHandle(h, buf, (uint)buf.Length, 0);
        if (n == 0 || n >= buf.Length) return null;
        var p = new string(buf, 0, (int)n);
        if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return null;
        return p.StartsWith(@"\\?\", StringComparison.Ordinal) ? p[4..] : p;
    }

    /// <summary>The real path of a folder to clean, or null when it is missing, not a folder, or a link itself.</summary>
    public static string? RealFolder(string dir)
    {
        using var h = Open(dir, FILE_READ_ATTRIBUTES | SYNCHRONIZE);
        if (h is null || !GetFileInformationByHandle(h, out var i)) return null;
        if ((i.Attributes & ATTR_REPARSE_POINT) != 0 || (i.Attributes & ATTR_DIRECTORY) == 0) return null;
        return FinalPath(h)?.TrimEnd('\\');
    }

    /// <summary>Delete one file, or one empty folder, only when it is really inside <paramref name="realRoot"/>. Bytes freed, or -1.</summary>
    public static long Delete(string path, string realRoot)
    {
        using var h = Open(path, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE);
        if (h is null || !GetFileInformationByHandle(h, out var i)) return -1;      // in use, gone, or no access
        if ((i.Attributes & ATTR_REPARSE_POINT) != 0) return -1;                      // a link: never
        bool dir = (i.Attributes & ATTR_DIRECTORY) != 0;
        if (!dir && i.Links > 1) return -1;                                           // other names point at the same file
        var real = FinalPath(h);
        if (real is null || !real.StartsWith(realRoot + @"\", StringComparison.OrdinalIgnoreCase)) return -1;
        byte yes = 1;
        if (!SetFileInformationByHandle(h, FileDispositionInfo, ref yes, 1)) return -1;   // a folder that is not empty stays
        return dir ? 0 : ((long)i.SizeHigh << 32) | i.SizeLow;
    }

    /// <summary>
    /// Clean a folder: files whose last change and creation are older than <paramref name="minAge"/> go, then the
    /// subfolders left empty (also older than that). The folder itself stays. Returns (files deleted, bytes freed).
    /// </summary>
    public static (int files, long bytes) CleanTree(string root, TimeSpan minAge)
    {
        var real = RealFolder(root);
        if (real is null) return (0, 0);
        var cutoff = DateTime.UtcNow - minAge;
        int files = 0;
        long bytes = 0;
        var opts = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = false, AttributesToSkip = 0, ReturnSpecialDirectories = false };

        void Walk(string dir, int depth)
        {
            if (depth > 40) return;
            List<FileSystemInfo> items;
            try { items = new DirectoryInfo(dir).EnumerateFileSystemInfos("*", opts).ToList(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return; }
            foreach (var it in items)
            {
                if (it.Attributes.HasFlag(FileAttributes.ReparsePoint)) continue;       // a link: not entered, not removed
                bool old = it.CreationTimeUtc < cutoff && (it is DirectoryInfo || it.LastWriteTimeUtc < cutoff);
                if (it is DirectoryInfo)
                {
                    Walk(it.FullName, depth + 1);
                    if (old) Delete(it.FullName, real);                                  // only when it is empty now
                }
                else if (old)
                {
                    long b = Delete(it.FullName, real);
                    if (b >= 0) { files++; bytes += b; }
                }
            }
        }

        Walk(real, 0);
        return (files, bytes);
    }

    /// <summary>Remove a folder that is empty and not a link (its parent is the "root" it must be inside).</summary>
    public static void RemoveEmpty(string dir)
    {
        var parent = Path.GetDirectoryName(dir.TrimEnd('\\'));
        var realParent = parent is null ? null : RealFolder(parent);
        if (realParent is not null) Delete(dir, realParent);
    }

    /// <summary>How many files match a pattern directly in a folder (not a link).</summary>
    public static int Count(string dir, string pattern)
    {
        if (RealFolder(dir) is null) return 0;
        try { return Directory.EnumerateFiles(dir, pattern, new EnumerationOptions { IgnoreInaccessible = true }).Count(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return 0; }
    }
}
