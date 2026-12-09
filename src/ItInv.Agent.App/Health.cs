using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace ItInv.Agent.App;

/// <summary>A health line: what, its value, and an optional tip when something needs attention.</summary>
public sealed record HealthItem(string Title, string Value, string? Tip, bool Warn);

/// <summary>Health readings the app takes itself, as the signed-in person (no admin rights needed).</summary>
public static class Health
{
    public static List<HealthItem> Read()
    {
        var list = new List<HealthItem>();

        // disk space on the Windows drive
        try
        {
            var root = Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\";
            var d = new DriveInfo(root);
            double free = d.AvailableFreeSpace, total = d.TotalSize;
            bool low = total > 0 && (free / total < 0.10 || free < 10.0 * 1024 * 1024 * 1024);
            list.Add(new HealthItem("Disk space (" + root.TrimEnd('\\') + ")", Gb(free) + " free of " + Gb(total), low
                ? "Your disk is nearly full. Delete files you no longer need or empty the Recycle Bin; a full disk slows the PC down and can stop updates."
                : null, low));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }

        // memory
        var m = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
        if (GlobalMemoryStatusEx(ref m))
        {
            bool busy = m.dwMemoryLoad >= 90;
            list.Add(new HealthItem("Memory", Gb(m.ullTotalPhys) + ", " + m.dwMemoryLoad + " % in use", busy
                ? "Memory is nearly full. Close programs and browser tabs you are not using."
                : null, busy));
        }

        // battery (laptops)
        if (GetSystemPowerStatus(out var p) && p.BatteryFlag != 128 && p.BatteryFlag != 255 && p.BatteryLifePercent <= 100)
        {
            string how = p.ACLineStatus == 1 ? ((p.BatteryFlag & 8) != 0 ? ", charging" : ", plugged in") : ", on battery";
            bool low = p.ACLineStatus != 1 && p.BatteryLifePercent < 20;
            list.Add(new HealthItem("Battery", p.BatteryLifePercent + " %" + how, low ? "The battery is low. Plug in the charger." : null, low));
        }

        // last restart, and whether Windows needs one to finish updates
        var up = TimeSpan.FromMilliseconds(Environment.TickCount64);
        bool pending = RestartPending();
        bool longUp = up.TotalDays >= 7;
        string since = up.TotalDays >= 1 ? (int)up.TotalDays + " day" + ((int)up.TotalDays == 1 ? "" : "s") + " ago"
                     : up.TotalHours >= 1 ? (int)up.TotalHours + " hour" + ((int)up.TotalHours == 1 ? "" : "s") + " ago" : "less than an hour ago";
        list.Add(new HealthItem("Last restart", since, longUp && !pending
            ? "Restart your PC now and then: it finishes updates and keeps Windows running smoothly."
            : null, longUp));
        if (pending) list.Add(new HealthItem("Updates", "A restart is needed to finish installing updates",
            "Save your work and restart the PC when you can.", true));

        return list;
    }

    private static bool RestartPending()
    {
        try
        {
            using var k1 = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
            if (k1 is not null) return true;
            using var k2 = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
            return k2 is not null;
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return false; }
    }

    private static string Gb(double bytes) => (bytes / 1024 / 1024 / 1024).ToString(bytes >= 100.0 * 1024 * 1024 * 1024 ? "0" : "0.0") + " GB";

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength, dwMemoryLoad;
        public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_POWER_STATUS
    {
        public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag;
        public int BatteryLifeTime, BatteryFullLifeTime;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX m);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS s);
}
