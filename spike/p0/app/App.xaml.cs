using System.Diagnostics;
using H.NotifyIcon;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ItInv.P0.App;

public partial class App : Application
{
    private MainWindow? _window;
    private TaskbarIcon? _tray;
    public static bool Exiting { get; private set; }

    public App()
    {
        // P0: any crash is written to %LOCALAPPDATA%\ItInvAgentP0\error.txt so a failed start can be diagnosed
        Log.Step("start " + Environment.ProcessPath);
        AppDomain.CurrentDomain.UnhandledException +=(_, e) => Log.Error("unhandled (domain)", e.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, e) => Log.Error("unobserved task", e.Exception);
        UnhandledException += (_, e) => Log.Error("unhandled (xaml): " + e.Message, e.Exception);
        try { InitializeComponent(); }
        catch (Exception e) { Log.Error("InitializeComponent", e); throw; }
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        // --tray: started at sign-in, so only the tray icon shows; otherwise the window opens too
        bool trayOnly = Environment.GetCommandLineArgs().Any(a => a.Equals("--tray", StringComparison.OrdinalIgnoreCase));
        Log.Step("launched" + (trayOnly ? " --tray" : ""));
        try { _window = new MainWindow(); Log.Step("window created"); }
        catch (Exception e) { Log.Error("MainWindow", e); throw; }
        try { CreateTray(); Log.Step("tray created"); }
        catch (Exception e) { Log.Error("tray", e); }   // the window still works without the tray
        if (trayOnly) StartupTime.Record("tray");   // the window records its own time when it first shows
        else ShowWindow();
    }

    private void CreateTray()
    {
        var menu = new MenuFlyout();
        var open = new MenuFlyoutItem { Text = "Open" };
        open.Click += (_, _) => ShowWindow();
        var exit = new MenuFlyoutItem { Text = "Exit" };
        exit.Click += (_, _) => ExitApp();
        menu.Items.Add(open);
        menu.Items.Add(exit);

        _tray = new TaskbarIcon
        {
            ToolTipText = "IT Inventory (P0 test)",
            Icon = new System.Drawing.Icon(Path.Combine(AppContext.BaseDirectory, "Assets", "app.ico")),
            ContextFlyout = menu,
            LeftClickCommand = new Relay(ShowWindow),
            NoLeftClickDelay = true,
        };
        _tray.ForceCreate();
    }

    private void ShowWindow()
    {
        if (_window is null) return;
        _window.AppWindow.Show();
        _window.Activate();
    }

    private void ExitApp()
    {
        Exiting = true;
        _tray?.Dispose();
        _window?.Close();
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

/// <summary>P0 diagnostics: start-up steps and errors in %LOCALAPPDATA%\ItInvAgentP0\error.txt.</summary>
public static class Log
{
    private static string File_ => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ItInvAgentP0", "error.txt");

    public static void Step(string what) => Write($"{DateTime.Now:s} {what}");

    public static void Error(string where, Exception? e) => Write($"{DateTime.Now:s} ERROR {where}: {e}");

    private static void Write(string line)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(File_)!);
            File.AppendAllText(File_, line + Environment.NewLine);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}

/// <summary>P0 measurement: process start to UI ready, written to %LOCALAPPDATA%\ItInvAgentP0\startup.txt.</summary>
public static class StartupTime
{
    public static double Ms { get; private set; }

    public static void Record(string mode)
    {
        try
        {
            Ms = (DateTime.Now - Process.GetCurrentProcess().StartTime).TotalMilliseconds;
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ItInvAgentP0");
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "startup.txt"), $"{DateTime.Now:s} {mode} {Ms:0} ms{Environment.NewLine}");
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
