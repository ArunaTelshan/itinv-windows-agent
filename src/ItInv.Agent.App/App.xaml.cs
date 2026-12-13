using System.Runtime.InteropServices;
using H.NotifyIcon;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ItInv.Agent.App;

/// <summary>
/// Start modes:
///   (none)    open the window (Start menu); a copy already running is shown instead
///   --tray    started at sign-in: only the notification-area icon, unless the inventory turned it off. The window
///             is made only when opened and ended when closed, so the app sitting there all day stays small.
///   --setup   "Connect this PC", started as administrator by the app itself: only the connect page, no tray
///   --remote  started by the service for a remote support session: the question, the bar with Stop and the chat
///             (<see cref="RemoteUi"/>); separate from the tray copy, and it ends with the session
/// </summary>
public partial class App : Application
{
    private const string InstanceName = @"Local\ItInvAgentApp";
    private MainWindow? _window;
    private TaskbarIcon? _tray;
    private Mutex? _instance;
    private RemoteUi? _remote;
    private EventWaitHandle? _showSignal;
    public static bool Exiting { get; private set; }
    public static bool SetupMode { get; private set; }

    public App()
    {
        AppDomain.CurrentDomain.UnhandledException += (_, e) => Log.Error("unhandled", e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) => { Log.Error("unobserved task", e.Exception); e.SetObserved(); };
        UnhandledException += (_, e) => { Log.Error("unhandled (xaml): " + e.Message, e.Exception); e.Handled = true; };
        InitializeComponent();
    }

    public bool HasTray => _tray is not null;

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        var argv = Environment.GetCommandLineArgs();
        bool trayOnly = argv.Any(a => a.Equals("--tray", StringComparison.OrdinalIgnoreCase));
        // closing the window must not end the app while its icon is in the notification area
        DispatcherShutdownMode = DispatcherShutdownMode.OnExplicitShutdown;
        if (argv.Any(a => a.Equals("--remote", StringComparison.OrdinalIgnoreCase)))
        {
            _remote = new RemoteUi();
            _remote.Start();
            return;
        }
        SetupMode = argv.Any(a => a.Equals("--setup", StringComparison.OrdinalIgnoreCase)) && ServiceClient.IsElevated();

        if (!SetupMode)
        {
            // one copy per signed-in person: a second start shows the first one's window
            _instance = new Mutex(true, InstanceName, out bool first);
            _showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, InstanceName + "-Show");
            if (!first)
            {
                if (!trayOnly) _showSignal.Set();
                Exit();
                return;
            }
            var dq = DispatcherQueue.GetForCurrentThread();
            new Thread(() =>
            {
                while (_showSignal.WaitOne()) dq.TryEnqueue(ShowWindow);
            }) { IsBackground = true, Name = "show-signal" }.Start();
        }

        if (SetupMode) { ShowWindow(); return; }

        if (trayOnly)
        {
            // the inventory may turn the tray icon off (System Settings); without an answer, show it
            var r = await ServiceClient.Call("info");
            var info = r.Data?["info"];
            if (r.Ok && info is not null && !J.B(info, "tray", true)) { ExitApp(); return; }
            CreateTray();
            if (_tray is null) { ExitApp(); return; }     // no icon could be made: nothing to show at sign-in
            TrimSoon();
        }
        else
        {
            CreateTray();
            ShowWindow();
        }
    }

    private void CreateTray()
    {
        try
        {
            var menu = new MenuFlyout();
            var open = new MenuFlyoutItem { Text = "Open" };
            open.Click += (_, _) => ShowWindow();
            var sync = new MenuFlyoutItem { Text = "Sync now" };
            sync.Click += async (_, _) => { ShowWindow(); if (_window is not null) await _window.SyncNow(); };
            menu.Items.Add(open);
            menu.Items.Add(sync);
            _tray = new TaskbarIcon
            {
                ToolTipText = "IT Inventory Agent",
                Icon = new System.Drawing.Icon(Path.Combine(AppContext.BaseDirectory, "Assets", "app.ico")),
                ContextFlyout = menu,
                LeftClickCommand = new Relay(ShowWindow),
                NoLeftClickDelay = true,
            };
            _tray.ForceCreate();
        }
        catch (Exception e) { Log.Error("tray", e); _tray = null; }   // the window still works without it
    }

    public void SetTrayTip(string text)
    {
        if (_tray is not null) _tray.ToolTipText = text.Length > 120 ? text[..120] : text;
    }

    public void ShowWindow()
    {
        if (Exiting) return;
        _window ??= new MainWindow();
        _window.AppWindow.Show();
        _window.Activate();
        _window.Refresh();
    }

    /// <summary>The window closed: keep only the icon (memory given back), or quit when there is no icon.</summary>
    public void WindowClosed()
    {
        _window = null;
        if (Exiting) return;
        if (SetupMode || _tray is null) { ExitApp(); return; }
        TrimSoon();
    }

    /// <summary>Quit: the tray icon goes, then the window, then the app.</summary>
    public void ExitApp()
    {
        if (Exiting) return;
        Exiting = true;
        _tray?.Dispose();
        _tray = null;
        var w = _window;
        _window = null;
        w?.Close();
        Exit();
    }

    /// <summary>A few seconds after the window goes: free what it used and hand the memory back to Windows.</summary>
    private void TrimSoon()
    {
        var t = DispatcherQueue.GetForCurrentThread().CreateTimer();
        t.Interval = TimeSpan.FromSeconds(3);
        t.IsRepeating = false;
        t.Tick += (_, _) =>
        {
            if (_window is not null || Exiting) return;
            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
            try { EmptyWorkingSet(System.Diagnostics.Process.GetCurrentProcess().Handle); } catch { }
        };
        t.Start();
    }

    [DllImport("psapi.dll")]
    private static extern int EmptyWorkingSet(IntPtr process);
}

/// <summary>Minimal ICommand for the tray's left click.</summary>
public sealed class Relay(Action run) : System.Windows.Input.ICommand
{
    public event EventHandler? CanExecuteChanged { add { } remove { } }
    public bool CanExecute(object? parameter) => true;
    public void Execute(object? parameter) => run();
}

/// <summary>Errors only, in %LOCALAPPDATA%\IT Inventory Agent\app.log (kept small).</summary>
public static class Log
{
    private static string File_ => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IT Inventory Agent", "app.log");

    /// <summary>A plain line (remote support's steps), so IT can see what the app did.</summary>
    public static void Info(string text)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(File_)!);
            File.AppendAllText(File_, $"{DateTime.Now:s} {text}{Environment.NewLine}");
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    public static void Error(string where, Exception? e)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(File_)!);
            var fi = new FileInfo(File_);
            if (fi.Exists && fi.Length > 256 * 1024) fi.Delete();
            File.AppendAllText(File_, $"{DateTime.Now:s} {where}: {e}{Environment.NewLine}");
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
