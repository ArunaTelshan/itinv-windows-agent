using System.Diagnostics;
using System.Net.Mail;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Text;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.Win32;
using Windows.ApplicationModel.DataTransfer;

namespace ItInv.Agent.App;

/// <summary>
/// The window: This PC (the inventory's record of it, Sync now), IT controls, Health, Get help; and, on a PC that
/// is not connected yet, Connect this PC. Everything shown comes from the local service; the app itself never
/// talks to the network.
/// </summary>
public sealed partial class MainWindow : Window
{
    private static readonly string[] NotConnected = ["not-configured", "installing", "failed", "agent-not-trusted"];
    private readonly DispatcherQueueTimer _timer;
    private JsonNode? _info;
    private JsonObject? _status;
    private bool _refreshing, _syncing, _connecting;
    /// <summary>A Sync now still running in the background: its result is shown when a refresh sees it end.</summary>
    private bool _syncPending;
    private string _page = "pc";

    public MainWindow()
    {
        InitializeComponent();
        // sizes in screen pixels: scale for the display (125 %, 150 % ...), and never smaller than the pages need
        double scale = GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(this)) / 96.0;
        if (scale <= 0) scale = 1;
        AppWindow.Resize(new Windows.Graphics.SizeInt32((int)(880 * scale), (int)(640 * scale)));
        if (AppWindow.Presenter is OverlappedPresenter op)
        {
            op.PreferredMinimumWidth = (int)(400 * scale);
            op.PreferredMinimumHeight = (int)(440 * scale);
        }
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "app.ico"));
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        // closing the window ends it (the app keeps only its notification-area icon, and gives the memory back);
        // without the icon, or in setup mode, closing quits the app
        Closed += (_, _) =>
        {
            _timer?.Stop();
            ((App)Application.Current).WindowClosed();
        };

        Nav.SelectedItem = NavPc;
        if (App.SetupMode)
        {
            TitleText.Text = "IT Inventory Agent - connect this PC";
            ShowPage("setup");
            SetupForm.Visibility = Visibility.Visible;
            Nav.IsPaneVisible = false;
        }

        _timer = DispatcherQueue.CreateTimer();
        _timer.Interval = TimeSpan.FromSeconds(30);
        _timer.Tick += (_, _) => { if (AppWindow.IsVisible) Refresh(); };
        _timer.Start();
    }

    private void Nav_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItem is NavigationViewItem { Tag: string tag }) ShowPage(tag);
    }

    /// <summary>On a narrow window the menu is only a button at the top left: start the page below it.</summary>
    private void Nav_DisplayModeChanged(NavigationView sender, NavigationViewDisplayModeChangedEventArgs args) =>
        PageArea.Padding = args.DisplayMode == NavigationViewDisplayMode.Minimal ? new Thickness(24, 52, 24, 28) : new Thickness(32, 12, 32, 28);

    private void ShowPage(string page)
    {
        _page = page;
        PcPage.Visibility = page == "pc" ? Visibility.Visible : Visibility.Collapsed;
        ControlsPage.Visibility = page == "controls" ? Visibility.Visible : Visibility.Collapsed;
        ToolsPage.Visibility = page == "tools" ? Visibility.Visible : Visibility.Collapsed;
        HealthPage.Visibility = page == "health" ? Visibility.Visible : Visibility.Collapsed;
        HelpPage.Visibility = page == "help" ? Visibility.Visible : Visibility.Collapsed;
        SetupPage.Visibility = page == "setup" ? Visibility.Visible : Visibility.Collapsed;
        if (page == "health") RenderHealth();
        if (page == "controls") HideDetail();
    }

    // ── refresh ────────────────────────────────────────────────────────────────────────────────────

    /// <summary>Ask the service for the PC's record and its state, and show them.</summary>
    public async void Refresh()
    {
        if (_refreshing) return;
        _refreshing = true;
        try
        {
            var info = await ServiceClient.Call("info");
            var status = info.Ok ? await ServiceClient.Call("status") : info;
            _status = status.Ok ? status.Data : null;
            _info = info.Ok ? info.Data?["info"] : null;
            string state = info.Ok ? J.S(info.Data, "state") : "";
            if (App.SetupMode) { RenderSetup(info, state); return; }
            if (!info.Ok)
            {
                Nav.IsPaneVisible = true;
                SetStatus(InfoBarSeverity.Error, "The agent service is not available", info.Message);
                SyncBtn.IsEnabled = false;
                RenderDetails(null, null);
                return;
            }
            if (Array.IndexOf(NotConnected, state) >= 0)
            {
                Nav.IsPaneVisible = false;
                ShowPage("setup");
                RenderSetup(info, state);
                return;
            }
            Nav.IsPaneVisible = true;
            if (_page == "setup") { Nav.SelectedItem = NavPc; ShowPage("pc"); }
            RenderConnected(info.Data);
        }
        catch (Exception e) { Log.Error("refresh", e); }
        finally { _refreshing = false; }
    }

    private void SetStatus(InfoBarSeverity sev, string title, string message)
    {
        StatusBar.Severity = sev;
        StatusBar.Title = title;
        StatusBar.Message = message;
    }

    private void RenderConnected(JsonObject? reply)
    {
        string org = J.S(_info, "org");
        TitleText.Text = org == "" ? "IT Inventory Agent" : "IT Inventory Agent - " + org;

        // the last time this PC checked in with IT: the service's own check-ins, or the last Sync now
        var sup = _status?["supervisor"];
        DateTime? last = J.T(sup, "lastCheckIn");
        string result = J.S(sup, "lastCheckInResult");
        var ls = J.T(_status, "lastSync");
        if (ls is not null && (last is null || ls > last) && J.S(_status, "lastSyncResult") != "running") { last = ls; result = J.S(_status, "lastSyncResult"); }

        string who = org == "" ? "your IT team" : org + " IT";
        if (result is "failed" or "timed out" || result.StartsWith("failed", StringComparison.Ordinal))
            SetStatus(InfoBarSeverity.Warning, "Managed by " + who, "The last sync did not finish" + (last is not null ? " (" + J.When(last.Value) + ")" : "") + ". It is tried again automatically.");
        else if (last is not null)
            SetStatus(InfoBarSeverity.Success, "Managed by " + who, "Last sync with IT: " + J.When(last.Value) + ".");
        else
            SetStatus(InfoBarSeverity.Success, "Managed by " + who, "Connected.");
        ((App)Application.Current).SetTrayTip("IT Inventory Agent" + (last is not null ? " - last sync " + J.When(last.Value) : ""));
        if (!_syncing) SyncBtn.IsEnabled = true;
        ShowSyncState();

        RenderDetails(_info, J.T(reply, "updated"));
        RenderControls();
        RenderTools();
        RenderHelp();
        if (_page == "health") RenderHealth();
    }

    // ── This PC ────────────────────────────────────────────────────────────────────────────────────

    private void RenderDetails(JsonNode? info, DateTime? updated)
    {
        var dev = info?["device"];
        var rows = new List<(string, string)>
        {
            ("PC name", Environment.MachineName),
            ("Signed in as", Environment.UserDomainName.Equals(Environment.MachineName, StringComparison.OrdinalIgnoreCase)
                ? Environment.UserName : Environment.UserDomainName + "\\" + Environment.UserName),
        };
        void Add(string label, string value) { if (value != "") rows.Add((label, value)); }
        Add("Asset tag", J.S(dev, "tag"));
        Add("Model", J.S(dev, "model") != "" ? J.S(dev, "model") : J.S(dev, "item"));
        Add("Serial number", J.S(dev, "serial"));
        Add("Assigned to", J.S(dev, "owner"));
        Add("Department", J.S(dev, "department"));
        Add("Branch", J.S(dev, "branch"));
        Add("Warranty", Warranty(J.S(dev, "warranty")));
        Add("Windows", WindowsName());

        Details.Children.Clear();
        Details.RowDefinitions.Clear();
        for (int i = 0; i < rows.Count; i++)
        {
            Details.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var l = new TextBlock { Text = rows[i].Item1, Foreground = Res("TextFillColorSecondaryBrush") };
            var v = new TextBlock { Text = rows[i].Item2, IsTextSelectionEnabled = true, TextWrapping = TextWrapping.Wrap };
            Grid.SetRow(l, i);
            Grid.SetRow(v, i);
            Grid.SetColumn(v, 1);
            Details.Children.Add(l);
            Details.Children.Add(v);
        }
        DetailsNote.Text = info is null
            ? "The details from your IT team's inventory show here after the next sync."
            : "From your IT team's inventory" + (updated is not null ? ", updated " + J.When(updated.Value) : "") + ". If something is wrong, tell your IT team.";
    }

    private static string Warranty(string date)
    {
        if (!DateTime.TryParse(date, out var d)) return "";
        int days = (int)(d.Date - DateTime.Today).TotalDays;
        string when = d.ToString("d MMM yyyy");
        return days < 0 ? "Ended " + when : days <= 60 ? "Until " + when + " (" + days + " day" + (days == 1 ? "" : "s") + " left)" : "Until " + when;
    }

    private static string WindowsName()
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            string name = k?.GetValue("ProductName") as string ?? "Windows";
            string ver = k?.GetValue("DisplayVersion") as string ?? "";
            if (int.TryParse(k?.GetValue("CurrentBuildNumber") as string, out int build) && build >= 22000) name = name.Replace("Windows 10", "Windows 11");
            return (name + " " + ver).Trim();
        }
        catch (Exception) { return "Windows"; }
    }

    private async void Sync_Click(object sender, RoutedEventArgs e) => await SyncNow();

    /// <summary>
    /// Sync now: the service runs one check-in. Most end within a minute; one that waits for the agent's own work (a
    /// full report after a restart takes a few minutes) goes on in the background, and its result shows when it ends.
    /// </summary>
    public async Task SyncNow()
    {
        if (_syncing) return;
        _syncing = true;
        SyncBtn.IsEnabled = false;
        SyncRing.IsActive = true;
        try
        {
            var r = await ServiceClient.Call("sync");
            if (!r.Ok) { SyncText.Text = r.Message; return; }
            SyncText.Text = "Syncing with IT…";
            _syncPending = true;
            var until = DateTime.Now.AddSeconds(60);
            while (DateTime.Now < until)
            {
                await Task.Delay(3000);
                var s = await ServiceClient.Call("status");
                if (s.Ok) _status = s.Data;
                if (!s.Ok || J.S(s.Data, "lastSyncResult") != "running") break;
            }
            ShowSyncState();
        }
        finally
        {
            _syncing = false;
            SyncBtn.IsEnabled = true;
            Refresh();
        }
    }

    /// <summary>The Sync now line: still running, or how the last one this window started ended.</summary>
    private void ShowSyncState()
    {
        string r = J.S(_status, "lastSyncResult");
        bool running = r == "running";
        SyncRing.IsActive = _syncing || running;
        _timer.Interval = TimeSpan.FromSeconds(running ? 10 : 30);   // look more often while a sync runs
        if (running)
        {
            if (_syncPending && !_syncing)
                SyncText.Text = "Still syncing in the background. After a restart the PC first sends its full report, which takes a few minutes; this page shows when it is done.";
            else if (!_syncPending)
                SyncText.Text = "Syncing with IT…";
            return;
        }
        if (!_syncPending) return;
        _syncPending = false;
        var t = J.T(_status, "lastSync");
        SyncText.Text = r == "ok" ? "Done" + (t is not null ? " (started " + t.Value.ToString("t") + ")" : "") + ": this PC is up to date with IT."
                      : r == "" ? "" : "The sync did not finish (" + r + "). It is tried again automatically.";
    }

    // ── IT controls ────────────────────────────────────────────────────────────────────────────────

    private void RenderControls()
    {
        ControlsList.Children.Clear();
        var list = (_info?["controls"] as JsonArray)?.OfType<JsonObject>().ToList() ?? [];
        ControlsIntro.Text = _info is null
            ? "The IT controls on this PC show here after the next sync with IT."
            : list.Count == 0
            ? "Your IT team does not manage any controls on this PC."
            : "Your IT team manages these on this PC. They apply to everyone who uses it.";
        var withDetails = (_info?["details_for"] as JsonArray)?.Select(n => n is JsonValue v && v.TryGetValue(out string? x) ? x ?? "" : "").ToHashSet() ?? [];
        foreach (var c in list)
        {
            var p = new StackPanel { Spacing = 2 };
            string key = J.S(c, "key"), title = J.S(c, "title");
            if (withDetails.Contains(key))
            {
                // the card opens this control's details (behind IT's PIN)
                var head = new Grid();
                head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                head.Children.Add(new TextBlock { Text = title, FontWeight = FontWeights.SemiBold });
                var more = new FontIcon { Glyph = "\uE76C", FontSize = 12, VerticalAlignment = VerticalAlignment.Center, Foreground = Res("TextFillColorSecondaryBrush") };
                Grid.SetColumn(more, 1);
                head.Children.Add(more);
                p.Children.Add(head);
            }
            else p.Children.Add(new TextBlock { Text = title, FontWeight = FontWeights.SemiBold });
            p.Children.Add(new TextBlock { Text = J.S(c, "text"), TextWrapping = TextWrapping.Wrap, Foreground = Res("TextFillColorSecondaryBrush") });
            long until = J.L(c, "paused_until");
            if (until > DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            {
                var t = DateTimeOffset.FromUnixTimeSeconds(until).LocalDateTime;
                p.Children.Add(new TextBlock { Text = "Paused by IT until " + t.ToString("ddd d MMM") + " " + t.ToString("t"), Margin = new Thickness(0, 4, 0, 0),
                                               Foreground = Res("SystemFillColorCautionBrush") });
            }
            if (withDetails.Contains(key))
            {
                var b = new Button
                {
                    Content = p, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch,
                    Padding = new Thickness(16, 12, 16, 12), CornerRadius = new CornerRadius(8),
                };
                Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(b, title + " - details");
                b.Click += (_, _) => OpenDetails(key, title);
                ControlsList.Children.Add(b);
            }
            else ControlsList.Children.Add(Card(p));
        }
    }

    /// <summary>The details the service handed over after the PIN; kept only while this window is open.</summary>
    private JsonObject? _details;

    private async void OpenDetails(string key, string title)
    {
        if (_details is null)
        {
            string mode = J.S(_info, "details_pin");
            if (mode == "off")
            {
                var r = await ServiceClient.Call(new JsonObject { ["cmd"] = "details", ["pin"] = "" });
                if (!r.Ok) { await Say(title, J.S(r.Data, "error") is { Length: > 0 } e ? e : r.Message); return; }
                _details = r.Data?["details"] as JsonObject;
            }
            else
            {
                var box = new PasswordBox { PlaceholderText = "PIN", MaxLength = 8, InputScope = new Microsoft.UI.Xaml.Input.InputScope { Names = { new Microsoft.UI.Xaml.Input.InputScopeName(Microsoft.UI.Xaml.Input.InputScopeNameValue.NumericPin) } } };
                var err = new TextBlock { TextWrapping = TextWrapping.Wrap, Foreground = Res("SystemFillColorCriticalBrush"), Visibility = Visibility.Collapsed };
                var body = new StackPanel { Spacing = 10 };
                body.Children.Add(new TextBlock { Text = "The details are for your IT team. Ask them for the PIN.", TextWrapping = TextWrapping.Wrap });
                body.Children.Add(box);
                body.Children.Add(err);
                var dlg = new ContentDialog
                {
                    Title = "IT controls - details", Content = body, PrimaryButtonText = "Open", CloseButtonText = "Cancel",
                    DefaultButton = ContentDialogButton.Primary, XamlRoot = Content.XamlRoot,
                };
                dlg.PrimaryButtonClick += async (d, a) =>
                {
                    var wait = a.GetDeferral();
                    try
                    {
                        var r = await ServiceClient.Call(new JsonObject { ["cmd"] = "details", ["pin"] = box.Password });
                        if (r.Ok && r.Data?["details"] is JsonObject got) { _details = got; return; }
                        a.Cancel = true;
                        err.Text = J.S(r.Data, "error") is { Length: > 0 } e ? e : r.Message;
                        err.Visibility = Visibility.Visible;
                        box.Password = "";
                        box.Focus(FocusState.Programmatic);
                    }
                    finally { wait.Complete(); }
                };
                if (await dlg.ShowAsync() != ContentDialogResult.Primary || _details is null) return;
            }
        }
        ShowDetail(key, title);
    }

    private string _detailKey = "", _detailTitle = "";

    private void ShowDetail(string key, string title)
    {
        _detailKey = key; _detailTitle = title;
        DetailPause.Visibility = J.B(_info, "can_pause") ? Visibility.Visible : Visibility.Collapsed;
        var d = _details?[key];
        DetailTitle.Text = title;
        DetailIntro.Text = J.S(d, "intro");
        DetailNote.Text = J.S(d, "note");
        DetailNote.Visibility = DetailNote.Text == "" ? Visibility.Collapsed : Visibility.Visible;
        DetailRows.Children.Clear();
        var rows = (d?["rows"] as JsonArray)?.OfType<JsonObject>().ToList() ?? [];
        if (rows.Count == 0) DetailRows.Children.Add(new TextBlock { Text = "Nothing to show for this control yet.", Foreground = Res("TextFillColorSecondaryBrush") });
        foreach (var r in rows)
        {
            var g = new Grid { ColumnSpacing = 16, Padding = new Thickness(0, 8, 0, 8), BorderThickness = new Thickness(0, 0, 0, 1), BorderBrush = Res("CardStrokeColorDefaultBrush") };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.Children.Add(new TextBlock { Text = J.S(r, "l"), TextWrapping = TextWrapping.Wrap, Foreground = Res("TextFillColorSecondaryBrush") });
            var v = new TextBlock { Text = J.S(r, "v"), TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
            if (J.B(r, "warn")) v.Foreground = Res("SystemFillColorCautionBrush");
            Grid.SetColumn(v, 1);
            g.Children.Add(v);
            DetailRows.Children.Add(g);
        }
        ControlsIntro.Visibility = Visibility.Collapsed;
        ControlsList.Visibility = Visibility.Collapsed;
        ControlDetail.Visibility = Visibility.Visible;
    }

    private void DetailBack_Click(object sender, RoutedEventArgs e) => HideDetail();

    private static readonly (int Minutes, string Label)[] PauseTimes =
        [(15, "15 minutes"), (30, "30 minutes"), (60, "1 hour"), (180, "3 hours"), (480, "8 hours"), (1440, "24 hours")];

    /// <summary>Pause this control on this PC with a code from IT (the PC's asset page, Policies tab).</summary>
    private async void DetailPause_Click(object sender, RoutedEventArgs e)
    {
        string area = _detailKey, title = _detailTitle;
        var time = new ComboBox { Header = "For", HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (var (_, label) in PauseTimes) time.Items.Add(label);
        time.SelectedIndex = 2;
        var code = new TextBox { Header = "Pause code from IT", PlaceholderText = "8 digits", MaxLength = 9,
                                 InputScope = new Microsoft.UI.Xaml.Input.InputScope { Names = { new Microsoft.UI.Xaml.Input.InputScopeName(Microsoft.UI.Xaml.Input.InputScopeNameValue.Number) } } };
        var err = new TextBlock { TextWrapping = TextWrapping.Wrap, Foreground = Res("SystemFillColorCriticalBrush"), Visibility = Visibility.Collapsed };
        var body = new StackPanel { Spacing = 12 };
        body.Children.Add(new TextBlock { TextWrapping = TextWrapping.Wrap,
            Text = "IT makes the code on this PC's page in the inventory (Policies tab), for this control and this length of time. It works for about 15 minutes. The control comes back on by itself." });
        body.Children.Add(time);
        body.Children.Add(code);
        body.Children.Add(err);
        string done = "";
        var dlg = new ContentDialog
        {
            Title = "Pause " + title, Content = body, PrimaryButtonText = "Pause", CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary, XamlRoot = Content.XamlRoot,
        };
        dlg.PrimaryButtonClick += async (d, a) =>
        {
            var wait = a.GetDeferral();
            try
            {
                int mins = PauseTimes[Math.Max(0, time.SelectedIndex)].Minutes;
                var r = await ServiceClient.Call(new JsonObject { ["cmd"] = "pause", ["area"] = area, ["minutes"] = mins.ToString(System.Globalization.CultureInfo.InvariantCulture), ["code"] = code.Text.Trim() });
                if (r.Ok) { done = J.S(r.Data, "message"); return; }
                a.Cancel = true;
                err.Text = J.S(r.Data, "error") is { Length: > 0 } m ? m : r.Message;
                err.Visibility = Visibility.Visible;
            }
            finally { wait.Complete(); }
        };
        if (await dlg.ShowAsync() != ContentDialogResult.Primary || done == "") return;
        await Say(title + " paused", done);
        Refresh();
    }

    private void HideDetail()
    {
        ControlDetail.Visibility = Visibility.Collapsed;
        ControlsIntro.Visibility = Visibility.Visible;
        ControlsList.Visibility = Visibility.Visible;
    }

    private async Task Say(string title, string text)
    {
        var dlg = new ContentDialog { Title = title, Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap }, CloseButtonText = "OK", XamlRoot = Content.XamlRoot };
        await dlg.ShowAsync();
    }

    // ── Tools ──────────────────────────────────────────────────────────────────────────────────────

    /// <summary>The tools the service knows (the same ids as the service and the inventory), in plain words.</summary>
    private static readonly (string Id, string Title, string Text, string? Ask)[] ToolDefs =
    [
        ("temp", "Free up space", "Deletes temporary files more than a day old: yours and Windows' own, including old Windows Update downloads.", null),
        ("dns", "Fix websites that will not open", "Clears the stored addresses of websites (the DNS cache), for when a site moved or will not load.", null),
        ("network", "Reset the network connection", "Gets a new network address and registers this PC again.",
            "You will be offline for a few seconds, and calls or downloads in progress may stop."),
        ("spooler", "Restart printing", "Restarts Windows' printing service, for when printing hangs.", null),
        ("printjobs", "Clear stuck print jobs", "Deletes every print job waiting on this PC and restarts printing.",
            "Every waiting print job on this PC is deleted, also other people's. Print again what you still need."),
        ("time", "Correct the clock", "Sets this PC's time from its time server.", null),
        ("winupdate", "Repair Windows Update", "Resets Windows Update's download folders, for when updates keep failing.",
            "This takes a few minutes. Restart the PC afterwards, then check for updates again."),
        ("gpupdate", "Apply company settings now", "Fetches and applies this PC's Group Policy settings now (PCs in a company domain).", null),
        ("audio", "Restart sound", "Restarts Windows' audio services, for when there is no sound.", null),
        ("sfc", "Repair Windows files", "Checks Windows' own system files and repairs damaged ones (sfc /\u2060scannow), for when Windows behaves oddly or crashes.",
            "This takes 10 to 30 minutes. You can keep working meanwhile; the result shows here."),
        ("chkdsk", "Check the disk for errors", "Checks the Windows drive for file system errors and bad sectors (chkdsk C: /\u2060x /\u2060f /\u2060r) at the next restart, and shows the result here afterwards.",
            "The check runs at the next restart, before Windows starts, and can take an hour or more on a large disk. Do not switch the PC off while it runs."),
    ];

    private readonly Dictionary<string, (Button Run, TextBlock Result)> _toolUi = [];
    private string _toolsShown = "";
    private bool _toolPolling;

    private void RenderTools()
    {
        var on = (_info?["tools"] as JsonArray)?.Select(n => n is JsonValue v && v.TryGetValue(out string? x) ? x ?? "" : "").ToHashSet() ?? [];
        var list = ToolDefs.Where(t => on.Contains(t.Id)).ToList();
        NavTools.Visibility = list.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (list.Count == 0 && _page == "tools") { Nav.SelectedItem = NavPc; ShowPage("pc"); }

        // build the cards when the list changes; otherwise only their results
        var sig = string.Join(",", list.Select(t => t.Id));
        if (sig != _toolsShown)
        {
            _toolsShown = sig;
            _toolUi.Clear();
            ToolsList.Children.Clear();
            foreach (var t in list)
            {
                var g = new Grid { ColumnSpacing = 16 };
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                var p = new StackPanel { Spacing = 2 };
                p.Children.Add(new TextBlock { Text = t.Title, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap });
                p.Children.Add(new TextBlock { Text = t.Text, TextWrapping = TextWrapping.Wrap, Foreground = Res("TextFillColorSecondaryBrush") });
                var result = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0), Visibility = Visibility.Collapsed };
                p.Children.Add(result);
                var run = new Button { Content = "Run", VerticalAlignment = VerticalAlignment.Center, MinWidth = 80 };
                var def = t;
                run.Click += async (_, _) => await RunTool(def.Id, def.Title, def.Ask);
                Grid.SetColumn(run, 1);
                g.Children.Add(p);
                g.Children.Add(run);
                ToolsList.Children.Add(Card(g));
                _toolUi[t.Id] = (run, result);
            }
        }
        ShowToolResults();
    }

    /// <summary>Each tool's last run on this PC (since the service started), from the service's status.</summary>
    private bool ShowToolResults()
    {
        bool running = false;
        var states = _status?["tools"] as JsonObject;
        foreach (var (id, ui) in _toolUi)
        {
            var s = states?[id];
            string state = J.S(s, "state");
            var at = J.T(s, "at");
            ui.Run.IsEnabled = state != "running";
            if (state == "") { ui.Result.Visibility = Visibility.Collapsed; continue; }
            running |= state == "running";
            ui.Result.Visibility = Visibility.Visible;
            ui.Result.Foreground = Res(state == "failed" ? "SystemFillColorCautionBrush" : "TextFillColorPrimaryBrush");
            ui.Result.Text = state == "running" ? "Running…"
                           : (state == "ok" ? "Done" : "Did not work") + (at is not null ? " (" + at.Value.ToString("t") + ")" : "") + ": " + J.S(s, "message");
        }
        return running;
    }

    private async Task RunTool(string id, string title, string? ask)
    {
        if (ask is not null)
        {
            var dlg = new ContentDialog
            {
                Title = title, Content = new TextBlock { Text = ask, TextWrapping = TextWrapping.Wrap },
                PrimaryButtonText = "Run", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Close, XamlRoot = Content.XamlRoot,
            };
            if (await dlg.ShowAsync() != ContentDialogResult.Primary) return;
        }
        if (_toolUi.TryGetValue(id, out var ui)) { ui.Run.IsEnabled = false; ui.Result.Visibility = Visibility.Visible; ui.Result.Text = "Starting…"; }
        var r = await ServiceClient.Call(new JsonObject { ["cmd"] = "tool", ["id"] = id });
        if (!r.Ok)
        {
            if (ui.Result is not null) { ui.Run.IsEnabled = true; ui.Result.Foreground = Res("SystemFillColorCautionBrush"); ui.Result.Text = J.S(r.Data, "error") is { Length: > 0 } e ? e : r.Message; }
            return;
        }
        if (_toolPolling) return;
        _toolPolling = true;
        try
        {
            // follow it until it ends (the longest, Repair Windows Update, takes a few minutes)
            var until = DateTime.Now.AddMinutes(60);     // Repair Windows files can take half an hour
            while (DateTime.Now < until)
            {
                await Task.Delay(2000);
                var s = await ServiceClient.Call("status");
                if (!s.Ok) break;
                _status = s.Data;
                if (!ShowToolResults()) break;
            }
        }
        finally { _toolPolling = false; }
    }

    // ── Health ─────────────────────────────────────────────────────────────────────────────────────

    private void RenderHealth()
    {
        HealthList.Children.Clear();
        foreach (var h in Health.Read())
        {
            var g = new Grid { ColumnSpacing = 12 };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            var icon = new FontIcon
            {
                Glyph = h.Warn ? "" : "", FontSize = 16, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 2, 0, 0),
                Foreground = Res(h.Warn ? "SystemFillColorCautionBrush" : "SystemFillColorSuccessBrush"),
            };
            var p = new StackPanel { Spacing = 2 };
            p.Children.Add(new TextBlock { Text = h.Title, FontWeight = FontWeights.SemiBold });
            p.Children.Add(new TextBlock { Text = h.Value, TextWrapping = TextWrapping.Wrap });
            if (h.Tip is not null) p.Children.Add(new TextBlock { Text = h.Tip, TextWrapping = TextWrapping.Wrap, Foreground = Res("TextFillColorSecondaryBrush") });
            Grid.SetColumn(p, 1);
            g.Children.Add(icon);
            g.Children.Add(p);
            HealthList.Children.Add(Card(g));
        }
    }

    // ── Get help ───────────────────────────────────────────────────────────────────────────────────

    private void RenderHelp()
    {
        HelpList.Children.Clear();
        var s = _info?["support"];
        string org = J.S(_info, "org");
        string phone = J.S(s, "phone"), extn = J.S(s, "extn"), email = J.S(s, "email"), portal = J.S(s, "portal");
        var secondary = Res("TextFillColorSecondaryBrush");

        if (Web(portal) is Uri u)
        {
            var b = new Button { Style = (Style)Application.Current.Resources["AccentButtonStyle"] };
            b.Content = IconText("", "Open the IT support portal");
            b.Click += async (_, _) => await Windows.System.Launcher.LaunchUriAsync(u);
            var p = new StackPanel { Spacing = 6 };
            p.Children.Add(new TextBlock { Text = "Ask for help, report a problem or follow your requests.", TextWrapping = TextWrapping.Wrap });
            p.Children.Add(b);
            HelpList.Children.Add(Card(p));
        }
        if (phone != "" || extn != "")
        {
            var p = new StackPanel { Spacing = 2 };
            p.Children.Add(new TextBlock { Text = "Phone", Foreground = secondary });
            p.Children.Add(new TextBlock { Text = phone + (extn != "" ? (phone != "" ? " " : "") + "(extension " + extn + ")" : ""), IsTextSelectionEnabled = true, FontSize = 16 });
            HelpList.Children.Add(Card(p));
        }
        if (Email(email) is string addr)
        {
            var p = new StackPanel { Spacing = 2 };
            p.Children.Add(new TextBlock { Text = "Email", Foreground = secondary });
            var link = new HyperlinkButton { Content = addr, Padding = new Thickness(0) };
            link.Click += async (_, _) => await Windows.System.Launcher.LaunchUriAsync(new Uri("mailto:" + Uri.EscapeDataString(addr).Replace("%40", "@")));
            p.Children.Add(link);
            HelpList.Children.Add(Card(p));
        }
        VersionText.Text = Versions();
        HelpIntro.Text = _info is null
            ? "Your IT team's contact details show here after the next sync with IT."
            : HelpList.Children.Count == 0
            ? "Your IT team has not added its contact details here yet."
            : "Contact " + (org == "" ? "your IT team" : org + " IT") + ":";
    }

    /// <summary>"IT Inventory Agent: app 0.4.0, service 0.4.0, agent 1.65.0" - for IT when something needs looking into.</summary>
    private string Versions()
    {
        string app = typeof(MainWindow).Assembly.GetName().Version?.ToString(3) ?? "?";
        string svc = J.S(_status, "serviceVersion"), agent = J.S(_status, "agentVersion");
        return "IT Inventory Agent: app " + app + (svc != "" ? ", service " + svc : "") + (agent != "" ? ", agent " + agent : "");
    }

    private bool _updating;

    /// <summary>
    /// Check for updates: the service runs a check-in that installs a newer version IT has approved for this PC at
    /// once (the agent updates itself at every check-in anyway), then this shows what happened, in plain words.
    /// </summary>
    private async void Update_Click(object sender, RoutedEventArgs e)
    {
        if (_updating) return;
        _updating = true;
        UpdateBtn.IsEnabled = false;
        UpdateRing.IsActive = true;
        UpdateText.Text = "Checking for updates…";
        var started = DateTime.Now.AddSeconds(-2);
        string agentBefore = J.S(_status, "agentVersion");
        try
        {
            var r = await ServiceClient.Call("update");
            if (!r.Ok) { UpdateText.Text = r.Message; return; }
            var until = DateTime.Now.AddMinutes(3);
            JsonObject? check = null;
            bool syncEnded = false;
            while (DateTime.Now < until)
            {
                await Task.Delay(3000);
                var s = await ServiceClient.Call("status");
                if (!s.Ok)
                {
                    // the service restarts while a new version installs
                    UpdateText.Text = "Installing the update. This window closes and the app comes back by itself in a minute or two.";
                    continue;
                }
                _status = s.Data;
                check = _status?["updateCheck"] as JsonObject;
                var at = J.T(check, "at");
                if (at is not null && at.Value >= started) break;
                syncEnded = J.S(_status, "lastSyncResult") != "running";
                if (syncEnded) break;
            }
            UpdateText.Text = UpdateMessage(check, started, agentBefore, syncEnded);
        }
        finally
        {
            _updating = false;
            UpdateBtn.IsEnabled = true;
            UpdateRing.IsActive = false;
            VersionText.Text = Versions();
        }
    }

    private string UpdateMessage(JsonObject? check, DateTime started, string agentBefore, bool syncEnded)
    {
        var at = J.T(check, "at");
        if (check is null || at is null || at.Value < started)
        {
            string r = J.S(_status, "lastSyncResult");
            return syncEnded && r != "ok"
                ? "IT could not be reached just now (" + r + "). Try again later; the PC also checks by itself."
                : "Still checking: the PC is sending its full report to IT first. Updates are installed right after it, by themselves.";
        }
        string agent = J.S(check, "agent"), target = J.S(check, "target"), note = J.S(check, "note");
        string agentNews = agentBefore != "" && agent != "" && agent != agentBefore ? " The agent was updated to " + agent + "." : "";
        return J.S(check, "state") switch
        {
            "installing" => "Installing version " + target + "." + agentNews + " This window closes and the app comes back by itself in a minute or two.",
            "failed" => "Version " + target + " could not be installed: " + note + " It is tried again later; tell IT if this stays.",
            "waiting" => "Version " + target + " will be installed shortly." + agentNews,
            _ => agentNews != "" ? "Up to date." + agentNews : "Up to date: this PC has the latest versions IT has approved.",
        };
    }

    /// <summary>An http(s) address only: never a file, a program or another protocol handler.</summary>
    private static Uri? Web(string s) =>
        Uri.TryCreate(s, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp) && u.UserInfo == "" ? u : null;

    private static string? Email(string s)
    {
        try { return s != "" && new MailAddress(s).Address == s && s.IndexOfAny(['?', '&', ' ']) < 0 ? s : null; }
        catch (FormatException) { return null; }
    }

    private void CopyDetails_Click(object sender, RoutedEventArgs e)
    {
        var dev = _info?["device"];
        var sb = new StringBuilder();
        sb.AppendLine("PC name: " + Environment.MachineName);
        if (J.S(dev, "tag") != "") sb.AppendLine("Asset tag: " + J.S(dev, "tag"));
        if (J.S(dev, "serial") != "") sb.AppendLine("Serial number: " + J.S(dev, "serial"));
        sb.AppendLine("Signed in as: " + Environment.UserName);
        sb.AppendLine(Versions());
        var dp = new DataPackage();
        dp.SetText(sb.ToString());
        Clipboard.SetContent(dp);
        CopyText.Text = "Copied. Paste it into your message.";
    }

    // ── Connect this PC ────────────────────────────────────────────────────────────────────────────

    private void RenderSetup(Reply info, string state)
    {
        TitleText.Text = "IT Inventory Agent";
        bool admin = App.SetupMode;
        SetupAsk.Visibility = !admin && state is "not-configured" or "failed" ? Visibility.Visible : Visibility.Collapsed;
        SetupForm.Visibility = admin && state is not ("installed" or "agent-not-trusted") ? Visibility.Visible : Visibility.Collapsed;
        string err = J.S(info.Data, "error");
        if (!info.Ok) Bar(InfoBarSeverity.Error, "The agent service is not available", info.Message);
        else if (state == "installed") Bar(InfoBarSeverity.Success, "Connected", "This PC is connected to your IT team's inventory." + (admin ? " You can close this window." : ""));
        else if (state == "installing") Bar(InfoBarSeverity.Informational, "Connecting…", "The agent is being installed. This takes a minute or two.");
        else if (state == "agent-not-trusted") Bar(InfoBarSeverity.Error, "The agent on this PC is not safe to run", err);
        else if (state == "failed" && err != "") Bar(InfoBarSeverity.Warning, "Could not connect", err);
        else SetupBar.IsOpen = false;
        SetupRing.IsActive = _connecting || state == "installing";
        ConnectBtn.IsEnabled = !_connecting && state != "installing";
    }

    private void Bar(InfoBarSeverity sev, string title, string message)
    {
        SetupBar.Severity = sev;
        SetupBar.Title = title;
        SetupBar.Message = message;
        SetupBar.IsOpen = true;
    }

    /// <summary>Start a copy of this app as administrator (UAC) that shows the connect form.</summary>
    private void Elevate_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!, "--setup") { UseShellExecute = true, Verb = "runas" });
        }
        catch (System.ComponentModel.Win32Exception x) when (x.NativeErrorCode == 1223) { }   // the person said no to UAC
        catch (Exception x) { Bar(InfoBarSeverity.Error, "Could not start as administrator", x.Message); }
    }

    private async void Connect_Click(object sender, RoutedEventArgs e)
    {
        if (_connecting) return;
        _connecting = true;
        ConnectBtn.IsEnabled = false;
        SetupRing.IsActive = true;
        try
        {
            var r = await ServiceClient.Call(new JsonObject { ["cmd"] = "setup", ["servers"] = ServerBox.Text.Trim(), ["token"] = TokenBox.Password.Trim() });
            if (!r.Ok) { Bar(InfoBarSeverity.Warning, "Could not connect", r.Message); return; }
            Bar(InfoBarSeverity.Informational, "Connecting…", r.Message);
            TokenBox.Password = "";
            var until = DateTime.Now.AddMinutes(16);
            while (DateTime.Now < until)
            {
                await Task.Delay(3000);
                var s = await ServiceClient.Call("info");
                string st = J.S(s.Data, "state");
                if (st is "installed" or "failed" or "agent-not-trusted" || !s.Ok) { _connecting = false; RenderSetup(s, st); return; }
            }
        }
        finally
        {
            _connecting = false;
            SetupRing.IsActive = false;
            ConnectBtn.IsEnabled = true;
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);

    // ── bits ───────────────────────────────────────────────────────────────────────────────────────

    /// <summary>A theme brush by name (follows light / dark); grey if the theme does not have it.</summary>
    private static Brush Res(string key) =>
        Application.Current.Resources.TryGetValue(key, out var v) && v is Brush b ? b : new SolidColorBrush(Microsoft.UI.Colors.Gray);

    private static Border Card(UIElement child) => new()
    {
        Padding = new Thickness(16, 12, 16, 12),
        CornerRadius = new CornerRadius(8),
        BorderThickness = new Thickness(1),
        Background = Res("CardBackgroundFillColorDefaultBrush"),
        BorderBrush = Res("CardStrokeColorDefaultBrush"),
        Child = child,
    };

    private static StackPanel IconText(string glyph, string text)
    {
        var p = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        p.Children.Add(new FontIcon { Glyph = glyph, FontSize = 14 });
        p.Children.Add(new TextBlock { Text = text });
        return p;
    }
}
