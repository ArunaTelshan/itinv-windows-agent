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
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        // --tray: started at sign-in, so only the tray icon shows; otherwise the window opens too
        bool trayOnly = Environment.GetCommandLineArgs().Any(a => a.Equals("--tray", StringComparison.OrdinalIgnoreCase));
        _window = new MainWindow();
        CreateTray();
        if (!trayOnly) ShowWindow();
        StartupTime.Record(trayOnly ? "tray" : "window");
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
