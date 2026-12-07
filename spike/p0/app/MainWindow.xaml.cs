using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.UI.Xaml;

namespace ItInv.P0.App;

public sealed partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        AppWindow.Resize(new Windows.Graphics.SizeInt32(760, 620));
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "app.ico"));
        // closing the window keeps the app in the tray
        AppWindow.Closing += (_, e) => { if (!App.Exiting) { e.Cancel = true; AppWindow.Hide(); } };

        PcName.Text = Environment.MachineName;
        OsName.Text = RuntimeInformation.OSDescription;
        UserName.Text = WindowsIdentity.GetCurrent().Name;
        Activated += OnFirstActivated;
    }

    private async void OnFirstActivated(object sender, WindowActivatedEventArgs e)
    {
        Activated -= OnFirstActivated;
        Timing.Text = $"Started in {StartupTime.Ms:0} ms";
        var r = await Call("hello");
        ServiceBar.Severity = r.ok ? Microsoft.UI.Xaml.Controls.InfoBarSeverity.Success : Microsoft.UI.Xaml.Controls.InfoBarSeverity.Error;
        ServiceBar.Message = r.ok ? "Connected to the service. " + r.server : r.text;
    }

    private async void Sync_Click(object sender, RoutedEventArgs e) => Show(await Call("sync"));
    private async void Dns_Click(object sender, RoutedEventArgs e) => Show(await Call("flushdns"));
    private async void Who_Click(object sender, RoutedEventArgs e) => Show(await Call("whoami"));

    private void Show((bool ok, string text, string server) r) => Result.Text = r.text;

    /// <summary>
    /// One request to the service. Before trusting the answer, check that the pipe really belongs to our service
    /// (its exe is in Program Files), not to a program that took the name first.
    /// </summary>
    private static async Task<(bool ok, string text, string server)> Call(string cmd)
    {
        try
        {
            using var c = new NamedPipeClientStream(".", Ipc.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await c.ConnectAsync(3000, cts.Token);
            string server = "";
            if (PipeNative.GetNamedPipeServerProcessId(c.SafePipeHandle.DangerousGetHandle(), out uint pid))
            {
                var exe = PipeNative.ProcessPath(pid) ?? "";
                var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                if (!exe.StartsWith(pf + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    return (false, "The pipe is not served by the installed service: " + (exe == "" ? "unknown program" : exe), "");
                server = "Service: " + exe;
            }
            await Ipc.WriteLineAsync(c, new JsonObject { ["cmd"] = cmd }, cts.Token);
            var line = await Ipc.ReadLineAsync(c, cts.Token);
            if (line is null) return (false, "The service closed the connection without an answer.", server);
            using var doc = JsonDocument.Parse(line);
            bool ok = doc.RootElement.TryGetProperty("ok", out var v) && v.ValueKind == JsonValueKind.True;
            return (ok, Pretty(doc.RootElement), server);
        }
        catch (TimeoutException) { return (false, "The service is not running.", ""); }
        catch (Exception ex) { return (false, ex.GetType().Name + ": " + ex.Message, ""); }
    }

    /// <summary>Indented JSON without reflection (works with Native AOT).</summary>
    private static string Pretty(JsonElement e)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true })) e.WriteTo(w);
        return Encoding.UTF8.GetString(ms.ToArray());
    }
}
