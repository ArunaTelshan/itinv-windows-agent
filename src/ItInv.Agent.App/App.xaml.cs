using H.NotifyIcon;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ItInv.Agent.App;

/// <summary>
/// Start modes:
///   (none)    open the window (Start menu); a copy already running is shown instead
///   --tray    started at sign-in: only the notification-area icon, unless the inventory turned it off
///   --setup   "Connect this PC", started as administrator by the app itself: only the connect page, no tray
/// </summary>
public partial class App : Application
{
    private const string InstanceName = @"Local\ItInvAgentApp";
    private MainWindow? _window;
    private TaskbarIcon? _tray;
    private Mutex? _instance;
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

        _window = new MainWindow();
        if (SetupMode) { ShowWindow(); return; }

        if (trayOnly)
        {
            // the inventory may turn the tray icon off (System Settings); without an answer, show it
            var r = await ServiceClient.Call("info");
            var info = r.Data?["info"];
            if (r.Ok && info is not null && !J.B(info, "tray", true)) { ExitApp(); return; }
            CreateTray();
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
        if (_window is null) return;
        _window.AppWindow.Show();
        _window.Activate();
        _window.Refresh();
    }

    /// <summary>Quit: the tray icon goes, then the window (unless it is closing already), then the app.</summary>
    public void ExitApp(bool fromWindow = false)
    {
        Exiting = true;
        _tray?.Dispose();
        _tray = null;
        if (!fromWindow) _window?.Close();
        Exit();
    }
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
