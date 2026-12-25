using System.Text.Json.Nodes;
using Microsoft.UI;
using Microsoft.UI.Text;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Documents;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Shapes;

namespace ItInv.Agent.App;

/// <summary>
/// "--remote": the service starts the app like this in the signed-in person's session for one remote support session.
///  - Ask the person: a question, "Name from IT wants to see and control your screen" - Allow / Don't allow (30 s)
///  - while connected: a small bar at the top of the screen, "Name from IT is controlling this PC", with Stop (always,
///    in every mode), and a chat tab at the right edge (a small arrow) that opens by itself when IT writes
/// Everything comes from the service (pipe: rc-events, rc-answer, rc-stop, rc-chat), only for this person's session.
/// The windows are built in code (no XAML), always on top and kept out of Alt+Tab. The person can drag each one
/// anywhere (any empty part of it), and make the bar smaller; Stop always stays on it.
/// </summary>
public sealed class RemoteUi
{
    private const string InstanceName = @"Local\ItInvAgentRemote";
    private Mutex? _instance;
    private Window? _ask, _bar, _chat;
    private string _sid = "", _tech = "IT", _phase = "";
    private int _v = -1, _lastChat, _askLeft;
    private bool _chatOpen, _answered, _quitting, _barSmall;
    private DispatcherTimer? _tick;

    // the parts that change
    private TextBlock? _askCount, _barText, _tabBadge, _chatNote;
    private Button? _allow, _deny, _stop, _send, _chatBtn, _shrink;
    private StackPanel? _messages;
    private ScrollViewer? _scroll;
    private TextBox? _input;
    private Grid? _tabPart, _panelPart;

    public async void Start()
    {
        // The copy of the last session may still be closing, or it carries on with this one: wait for it, so the person
        // is never left without the bar and its Stop.
        try
        {
            _instance = new Mutex(false, InstanceName);
            int tries = 0;
            while (!Mine(_instance)) { if (++tries > 40) { Quit(); return; } await Task.Delay(300); }
        }
        catch (Exception e) { Log.Error("remote", e); Quit(); return; }
        Log.Info("remote: started");
        VisualFx.RestoreLeftover();   // an earlier session that ended without putting the wallpaper / animations back
        _ = Loop();
    }

    private static bool Mine(Mutex m)
    {
        try { return m.WaitOne(0); }
        catch (AbandonedMutexException) { return true; }       // the other copy has ended
    }

    private async Task Loop()
    {
        int misses = 0;
        try
        {
            while (true)
            {
                var r = await ServiceClient.Call(new JsonObject { ["cmd"] = "rc-events", ["v"] = _v.ToString() });
                if (!r.Ok || r.Data is null)
                {
                    if (++misses > 5) break;
                    await Task.Delay(2000);
                    continue;
                }
                misses = 0;
                _v = (int)J.L(r.Data, "v");
                string phase = J.S(r.Data, "phase");
                if (phase is "none" or "") break;
                Apply(r.Data, phase);
                if (phase == "ended" && !await PickedUp()) break;
            }
        }
        catch (Exception e) { Log.Error("remote", e); }
        Quit();
    }

    /// <summary>
    /// A session ended: its last message stays for 6 s. When the connection only dropped, IT may pick the session up in
    /// that time (a new session): then this carries on with the same windows. False = nothing came, close.
    /// </summary>
    private async Task<bool> PickedUp()
    {
        var close = Task.Delay(6000);
        while (true)
        {
            var next = ServiceClient.Call(new JsonObject { ["cmd"] = "rc-events", ["v"] = _v.ToString() });
            if (await Task.WhenAny(next, close) == close) return false;
            var r = await next;
            if (!r.Ok || r.Data is null) { await close; return false; }
            string phase = J.S(r.Data, "phase");
            if (phase is "none" or "") return false;
            _v = (int)J.L(r.Data, "v");
            if (J.S(r.Data, "sid") == _sid) continue;
            Apply(r.Data, phase);
            if (phase != "ended") return true;
        }
    }

    private void Apply(JsonObject d, string phase)
    {
        if (J.S(d, "sid") != _sid)
        {
            // another session than before (or the first): its own question, chat numbering and Stop
            _answered = false; _lastChat = 0;
            if (_stop is not null) { _stop.IsEnabled = true; _stop.Visibility = Visibility.Visible; }
            if (_input is not null) _input.IsEnabled = true;
            if (_send is not null) _send.IsEnabled = true;
        }
        _sid = J.S(d, "sid");
        _tech = J.S(d, "tech") is { Length: > 0 } t ? t : "IT";
        bool viewer = J.B(d, "viewer");
        // while IT is connected: wallpaper and animations off (less to send), back as they were at the end
        if (phase == "on" && viewer) VisualFx.Set(J.B(d, "fx", true));
        else if (phase == "ended") VisualFx.Set(false);
        if (phase == "asking")
        {
            _askLeft = (int)J.L(d, "askLeft");
            ShowAsk();
        }
        else if (_ask is not null) { _quitting = true; CloseWindow(ref _ask); _quitting = false; _tick?.Stop(); }

        if (phase == "on" && _phase != "on") { ShowBar(); ShowChat(); }
        _phase = phase;
        if (_barText is not null)
        {
            _barText.Inlines.Clear();
            if (phase == "ended")
            {
                _barText.Inlines.Add(new Run { Text = "Remote support ended. " + J.S(d, "why") });
                if (_stop is not null) _stop.Visibility = Visibility.Collapsed;
                if (_input is not null) _input.IsEnabled = false;
                if (_send is not null) _send.IsEnabled = false;
            }
            else
            {
                _barText.Inlines.Add(new Run { Text = _tech, FontWeight = FontWeights.SemiBold });
                _barText.Inlines.Add(new Run { Text = viewer ? " from IT is controlling this PC" : " from IT is connecting to this PC..." });
            }
        }
        if (d["chat"] is JsonArray chat) AddMessages(chat);
    }

    // ── windows ──────────────────────────────────────────────────────────────────────────────────

    private Window MakeWindow(UIElement content, string title)
    {
        var w = new Window { Content = content, Title = title };
        var ap = w.AppWindow;
        if (ap.Presenter is OverlappedPresenter p)
        {
            p.IsAlwaysOnTop = true;
            p.IsResizable = false;
            p.IsMaximizable = false;
            p.IsMinimizable = false;
            p.SetBorderAndTitleBar(true, false);
            // Windows keeps windows at least ~140 px wide unless told otherwise: the folded chat tab is 40 px
            p.PreferredMinimumWidth = 32;
            p.PreferredMinimumHeight = 32;
        }
        ap.IsShownInSwitchers = false;
        try { ap.SetIcon(System.IO.Path.Combine(AppContext.BaseDirectory, "Assets", "app.ico")); } catch (Exception) { }
        return w;
    }

    /// <summary>
    /// Lets the person move a window by dragging any empty part of it (these windows have no title bar). The window
    /// follows the pointer itself: Windows' own move loop (WM_NCLBUTTONDOWN) never saw the button that WinUI had already
    /// taken, so it went into "move" mode and waited for a second click. The pointer is captured from the press, so a
    /// quick drag does not leave the small window behind; a press that does not travel is a click (the chat tab).
    /// </summary>
    private static void Draggable(Window w, UIElement surface, Action? click = null)
    {
        Point at = default, from = default;       // where the pointer and the window were at the press (screen pixels)
        bool down = false, moving = false;
        surface.PointerPressed += (_, e) =>
        {
            var pt = e.GetCurrentPoint(surface);
            if (!pt.Properties.IsLeftButtonPressed) return;
            if (!GetCursorPos(out at)) return;
            from = new Point { X = w.AppWindow.Position.X, Y = w.AppWindow.Position.Y };
            down = surface.CapturePointer(e.Pointer);
            moving = false;
        };
        surface.PointerMoved += (_, _) =>
        {
            if (!down || !GetCursorPos(out var now)) return;
            int dx = now.X - at.X, dy = now.Y - at.Y;
            if (!moving && Math.Abs(dx) < 5 && Math.Abs(dy) < 5) return;
            moving = true;
            w.AppWindow.Move(new Windows.Graphics.PointInt32(from.X + dx, from.Y + dy));
        };
        surface.PointerReleased += (_, e) =>
        {
            if (!down) return;
            down = false;
            surface.ReleasePointerCapture(e.Pointer);
            if (!moving) { click?.Invoke(); return; }
            // never left hanging over the edge of its screen, where its buttons could not be reached
            var ap = w.AppWindow;
            var wa = DisplayArea.GetFromWindowId(ap.Id, DisplayAreaFallback.Nearest).WorkArea;
            var fit = Fit(ap.Position.X, ap.Position.Y, ap.Size.Width, ap.Size.Height, wa);
            if (fit.X != ap.Position.X || fit.Y != ap.Position.Y) ap.Move(new Windows.Graphics.PointInt32(fit.X, fit.Y));
        };
        surface.PointerCaptureLost += (_, _) => down = false;
    }

    /// <summary>Resize a window keeping its right edge (chat) or its centre (bar), and its top, inside its own screen.</summary>
    private void Resize(Window w, int width, int height, bool keepRight)
    {
        var ap = w.AppWindow;
        var wa = DisplayArea.GetFromWindowId(ap.Id, DisplayAreaFallback.Nearest).WorkArea;
        double sc = ScaleOf(w);   // the scaling of the screen it is on now (the person may have dragged it to another)
        int pw = (int)(width * sc), ph = (int)(height * sc);
        // the right edge (chat) or the middle (bar) stays where it is, but never past the edge of this screen
        int edge = Math.Min(ap.Position.X + ap.Size.Width, wa.X + wa.Width);
        int x = keepRight ? edge - pw : ap.Position.X + (ap.Size.Width - pw) / 2;
        int y = keepRight ? ap.Position.Y + (ap.Size.Height - ph) / 2 : ap.Position.Y;
        SetBounds(w, x, y, pw, ph, wa, keepRight);
    }

    private static Brush B(string key, Windows.UI.Color fallback) =>
        Application.Current.Resources.TryGetValue(key, out var v) && v is Brush b ? b : new SolidColorBrush(fallback);

    private static Grid Surface(UIElement child, double padding)
    {
        var g = new Grid { Background = B("ApplicationPageBackgroundThemeBrush", Colors.White), Padding = new Thickness(padding) };
        g.Children.Add(child);
        return g;
    }

    /// <summary>The display scaling of the screen the window is on now (150% = 1.5).</summary>
    private static double ScaleOf(Window w)
    {
        double s = GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(w)) / 96.0;
        return s > 0 ? s : 1;
    }

    private void Place(Window w, int width, int height, string where)
    {
        var wa = DisplayArea.Primary.WorkArea;   // always the main screen, where people look
        // onto the main screen first: Windows then rescales the window for that screen, and the size below uses the
        // main screen's scaling (sized for another screen, a window at the edge ended up half on the next screen)
        w.AppWindow.Move(new Windows.Graphics.PointInt32(wa.X + wa.Width / 3, wa.Y + wa.Height / 3));
        double sc = ScaleOf(w);
        int pw = (int)(width * sc), ph = (int)(height * sc);
        int x = where switch
        {
            "right" => wa.X + wa.Width - pw,
            _ => wa.X + (wa.Width - pw) / 2,
        };
        int y = where switch
        {
            "top" => wa.Y + (int)(6 * sc),
            _ => wa.Y + (wa.Height - ph) / 2,
        };
        SetBounds(w, x, y, pw, ph, wa, keepRight: where == "right");
    }

    /// <summary>
    /// Size and place a window inside one screen's work area, then check the size Windows really gave it (it can
    /// refuse a size, or rescale for another screen) and place it again by that size, so it never hangs over the
    /// edge onto the next screen. keepRight: it lines up with where its right edge was meant to be.
    /// </summary>
    private static void SetBounds(Window w, int x, int y, int pw, int ph, Windows.Graphics.RectInt32 wa, bool keepRight)
    {
        var ap = w.AppWindow;
        int right = x + pw;
        ap.MoveAndResize(Fit(x, y, pw, ph, wa));
        var got = ap.Size;
        if (got.Width == pw && got.Height == ph) return;
        int nx = keepRight ? right - got.Width : x;
        int ny = y + (ph - got.Height) / 2;
        var fit = Fit(nx, ny, got.Width, got.Height, wa);
        ap.Move(new Windows.Graphics.PointInt32(fit.X, fit.Y));
    }

    private static Windows.Graphics.RectInt32 Fit(int x, int y, int pw, int ph, Windows.Graphics.RectInt32 wa)
    {
        pw = Math.Min(pw, wa.Width); ph = Math.Min(ph, wa.Height);
        x = Math.Clamp(x, wa.X, wa.X + wa.Width - pw);
        y = Math.Clamp(y, wa.Y, wa.Y + wa.Height - ph);
        return new Windows.Graphics.RectInt32(x, y, pw, ph);
    }

    private void ShowAsk()
    {
        if (_ask is null)
        {
            var title = new TextBlock { FontSize = 18, FontWeight = FontWeights.SemiBold, Text = "Remote support", Margin = new Thickness(0, 0, 0, 8) };
            var who = new TextBlock { TextWrapping = TextWrapping.Wrap, FontSize = 14 };
            who.Inlines.Add(new Run { Text = _tech, FontWeight = FontWeights.SemiBold });
            who.Inlines.Add(new Run { Text = " from IT wants to see and control your screen." });
            var what = new TextBlock
            {
                TextWrapping = TextWrapping.Wrap, Opacity = 0.75, Margin = new Thickness(0, 6, 0, 0),
                Text = "They will see everything on your screen and can use your mouse and keyboard. You can stop it at any time.",
            };
            _askCount = new TextBlock { Opacity = 0.75, VerticalAlignment = VerticalAlignment.Center };
            _deny = new Button { Content = "Don't allow", MinWidth = 110 };
            _allow = new Button { Content = "Allow", MinWidth = 110, Style = Application.Current.Resources.TryGetValue("AccentButtonStyle", out var st) ? st as Style : null };
            _deny.Click += async (_, _) => await Answer(false);
            _allow.Click += async (_, _) => await Answer(true);
            var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, HorizontalAlignment = HorizontalAlignment.Right };
            buttons.Children.Add(_deny);
            buttons.Children.Add(_allow);
            var foot = new Grid { Margin = new Thickness(0, 18, 0, 0) };
            foot.Children.Add(_askCount);
            foot.Children.Add(buttons);
            var stack = new StackPanel();
            stack.Children.Add(title); stack.Children.Add(who); stack.Children.Add(what); stack.Children.Add(foot);
            var askSurface = Surface(stack, 22);
            _ask = MakeWindow(askSurface, "Remote support");
            Draggable(_ask, askSurface);
            _ask.AppWindow.Closing += (win, e) => { if (_quitting) return; e.Cancel = true; _ = Answer(false); };   // closing it = Don't allow
            Place(_ask, 470, 236, "center");
            _ask.Activate();
            Log.Info("remote: showing the question from " + _tech);
            ToFront(_ask);   // in front of the window the person is using, with the focus on the question
            // kept above everything else until answered, so it is not lost behind another window
            if (_top is null)
            {
                _top = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
                _top.Tick += (_, _) => { KeepOnTop(_ask); KeepOnTop(_bar); KeepOnTop(_chat); };
                _top.Start();
            }
            _tick = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _tick.Tick += (_, _) =>
            {
                if (_askLeft > 0) _askLeft--;
                if (_askCount is not null) _askCount.Text = _answered ? "" : "Answer in " + _askLeft + " s";
            };
            _tick.Start();
        }
        if (_askCount is not null) _askCount.Text = _answered ? "" : "Answer in " + _askLeft + " s";
    }

    private async Task Answer(bool allow)
    {
        if (_answered) return;
        _answered = true;
        if (_allow is not null) _allow.IsEnabled = false;
        if (_deny is not null) _deny.IsEnabled = false;
        await ServiceClient.Call(new JsonObject { ["cmd"] = "rc-answer", ["sid"] = _sid, ["allow"] = allow ? "yes" : "no" });
    }

    private void ShowBar()
    {
        if (_bar is not null) return;
        var dot = new Ellipse { Width = 10, Height = 10, Fill = new SolidColorBrush(Colors.Red), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(4, 0, 10, 0) };
        _barText = new TextBlock { VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap, MaxLines = 2, TextTrimming = TextTrimming.CharacterEllipsis };
        var chatBtn = new Button { Content = "Chat", Margin = new Thickness(8, 0, 0, 0), Padding = new Thickness(10, 3, 10, 3) };
        chatBtn.Click += (_, _) => OpenChat(!_chatOpen);
        _chatBtn = chatBtn;
        // smaller: only the red dot and Stop stay (Stop can never be hidden)
        _shrink = new Button { Content = new FontIcon { Glyph = "\uE921", FontSize = 12 }, Margin = new Thickness(6, 0, 0, 0), Padding = new Thickness(8, 6, 8, 6) };
        ToolTipService.SetToolTip(_shrink, "Make smaller");
        _shrink.Click += (_, _) => ShrinkBar(!_barSmall);
        var grip = new FontIcon { Glyph = "\uE76F", FontSize = 14, Opacity = 0.5, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(2, 0, 4, 0) };   // gripper: drag to move
        ToolTipService.SetToolTip(grip, "Drag to move");
        var stop = new Button { Content = "Stop", Margin = new Thickness(6, 0, 0, 0), Padding = new Thickness(12, 3, 12, 3) };
        stop.Click += async (_, _) =>
        {
            stop.IsEnabled = false;
            await ServiceClient.Call(new JsonObject { ["cmd"] = "rc-stop", ["sid"] = _sid });
        };
        _stop = stop;
        var g = new Grid { VerticalAlignment = VerticalAlignment.Center };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(dot, 1); Grid.SetColumn(_barText, 2); Grid.SetColumn(chatBtn, 3); Grid.SetColumn(stop, 4); Grid.SetColumn(_shrink, 5);
        g.Children.Add(grip); g.Children.Add(dot); g.Children.Add(_barText); g.Children.Add(chatBtn); g.Children.Add(stop); g.Children.Add(_shrink);
        var barSurface = Surface(g, 6);
        _bar = MakeWindow(barSurface, "Remote support");
        Draggable(_bar, barSurface);
        _bar.AppWindow.Closing += (_, e) => { if (!_quitting) e.Cancel = true; };      // Stop is the way to end it
        Place(_bar, BarWidth, BarHeight, "top");
        _bar.Activate();
        // other "always on top" windows (a full-screen video, another app's toolbar) can cover it: put it back on top
        if (_top is null)
        {
            _top = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
            _top.Tick += (_, _) => { KeepOnTop(_ask); KeepOnTop(_bar); KeepOnTop(_chat); };
            _top.Start();
        }
    }

    private DispatcherTimer? _top;

    private int BarWidth => _tech.Length > 24 ? 660 : 560;
    private int BarHeight => _tech.Length > 24 ? 64 : 46;

    /// <summary>The bar made small (grip, red dot, Stop, and the button to show it in full again) or in full.</summary>
    private void ShrinkBar(bool small)
    {
        if (_bar is null || _barText is null || _chatBtn is null || _shrink is null) return;
        _barSmall = small;
        _barText.Visibility = small ? Visibility.Collapsed : Visibility.Visible;
        _chatBtn.Visibility = small ? Visibility.Collapsed : Visibility.Visible;
        _shrink.Content = new FontIcon { Glyph = small ? "\uE740" : "\uE921", FontSize = 12 };
        ToolTipService.SetToolTip(_shrink, small ? "Show in full" : "Make smaller");
        Resize(_bar, small ? 190 : BarWidth, small ? 46 : BarHeight, keepRight: false);
    }

    /// <summary>
    /// Bring a window in front of whatever the person is using and give it the focus. Windows refuses that to an app
    /// that was not started by the person; joining the input of the window in front for a moment is the documented
    /// way around it for a window the person has to answer.
    /// </summary>
    private static void ToFront(Window? w)
    {
        if (w is null) return;
        try
        {
            nint h = WinRT.Interop.WindowNative.GetWindowHandle(w);
            nint fg = GetForegroundWindow();
            uint me = GetCurrentThreadId(), them = fg != 0 ? GetWindowThreadProcessId(fg, out _) : 0;
            bool joined = them != 0 && them != me && AttachThreadInput(me, them, true);
            try
            {
                SetWindowPos(h, new IntPtr(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0040);   // HWND_TOPMOST; NOSIZE | NOMOVE | SHOWWINDOW
                BringWindowToTop(h);
                SetForegroundWindow(h);
            }
            finally { if (joined) AttachThreadInput(me, them, false); }
        }
        catch (Exception) { }
    }

    private static void KeepOnTop(Window? w)
    {
        if (w is null) return;
        try { SetWindowPos(WinRT.Interop.WindowNative.GetWindowHandle(w), new IntPtr(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010); }   // HWND_TOPMOST; NOSIZE | NOMOVE | NOACTIVATE
        catch (Exception) { }
    }

    private void ShowChat()
    {
        if (_chat is not null) return;
        // collapsed: a slim tab with an arrow (and how many messages are unread)
        var icon = new FontIcon { Glyph = "\uE8BD", FontSize = 18, HorizontalAlignment = HorizontalAlignment.Center };       // message
        var arrow = new FontIcon { Glyph = "\uE76B", FontSize = 12, HorizontalAlignment = HorizontalAlignment.Center, Opacity = 0.8 };   // chevron left
        _tabBadge = new TextBlock { FontSize = 12, HorizontalAlignment = HorizontalAlignment.Center, Foreground = new SolidColorBrush(Colors.Red), FontWeight = FontWeights.SemiBold };
        var tabStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Center, Spacing = 8 };
        tabStack.Children.Add(icon); tabStack.Children.Add(arrow); tabStack.Children.Add(_tabBadge);
        _tabPart = new Grid { Background = new SolidColorBrush(Colors.Transparent) };
        _tabPart.Children.Add(tabStack);
        ToolTipService.SetToolTip(_tabPart, "Chat with IT");

        // open: messages and a reply box
        // "Chat with IT", and who it is underneath (wraps, so a long name shows in full)
        var head = new Grid { Margin = new Thickness(0, 0, 0, 8), ColumnSpacing = 8 };
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        head.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var headText = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        headText.Children.Add(new TextBlock { Text = "Chat with IT", FontWeight = FontWeights.SemiBold, FontSize = 15 });
        headText.Children.Add(new TextBlock { Text = _tech, FontSize = 12, Opacity = 0.7, TextWrapping = TextWrapping.Wrap });
        var close = new Button { Content = new FontIcon { Glyph = "\uE76C", FontSize = 12 }, VerticalAlignment = VerticalAlignment.Top, Padding = new Thickness(8, 6, 8, 6) };   // chevron right
        ToolTipService.SetToolTip(close, "Hide the chat");
        close.Click += (_, _) => OpenChat(false);
        Grid.SetColumn(close, 1);
        head.Children.Add(headText); head.Children.Add(close);
        _messages = new StackPanel { Spacing = 6 };
        _scroll = new ScrollViewer { Content = _messages, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        _chatNote = new TextBlock { Opacity = 0.7, FontSize = 12, TextWrapping = TextWrapping.Wrap, Text = "Messages from IT show here. Write below to reply." };
        _messages.Children.Add(_chatNote);
        _input = new TextBox { PlaceholderText = "Write a reply", MaxLength = 2000, TextWrapping = TextWrapping.Wrap };
        _input.KeyDown += async (_, e) =>
        {
            if (e.Key != Windows.System.VirtualKey.Enter) return;
            e.Handled = true;
            await Send();
        };
        _send = new Button { Content = "Send", Margin = new Thickness(6, 0, 0, 0), VerticalAlignment = VerticalAlignment.Bottom };
        _send.Click += async (_, _) => await Send();
        var reply = new Grid { Margin = new Thickness(0, 8, 0, 0) };
        reply.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        reply.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(_send, 1);
        reply.Children.Add(_input); reply.Children.Add(_send);
        _panelPart = new Grid { Visibility = Visibility.Collapsed };
        _panelPart.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        _panelPart.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        _panelPart.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetRow(_scroll, 1); Grid.SetRow(reply, 2);
        _panelPart.Children.Add(head); _panelPart.Children.Add(_scroll); _panelPart.Children.Add(reply);

        var root = new Grid();
        root.Children.Add(_tabPart);
        root.Children.Add(_panelPart);
        var chatSurface = Surface(root, 6);
        _chat = MakeWindow(chatSurface, "Chat with IT");
        Draggable(_chat, chatSurface, () => { if (!_chatOpen) OpenChat(true); });
        _chat.AppWindow.Closing += (_, e) => { if (_quitting) return; e.Cancel = true; OpenChat(false); };
        Place(_chat, 40, 120, "right");
        _chat.Activate();
        _bar?.Activate();          // the bar stays the one in front
    }

    /// <summary>Open (a panel at the right edge) or fold back to the small arrow tab. Never takes the keyboard by itself.</summary>
    private void OpenChat(bool open)
    {
        if (_chat is null || _tabPart is null || _panelPart is null) return;
        _chatOpen = open;
        _tabPart.Visibility = open ? Visibility.Collapsed : Visibility.Visible;
        _panelPart.Visibility = open ? Visibility.Visible : Visibility.Collapsed;
        // grows to the left from where it is (the right edge at first; wherever the person dragged it after)
        if (open) { Resize(_chat, 340, 460, keepRight: true); if (_tabBadge is not null) _tabBadge.Text = ""; ScrollDown(); }
        else Resize(_chat, 40, 120, keepRight: true);
    }

    private void AddMessages(JsonArray chat)
    {
        if (_messages is null) return;
        bool fromIt = false;
        foreach (var m in chat)
        {
            int n = (int)J.L(m, "n");
            if (n <= _lastChat) continue;
            _lastChat = n;
            bool mine = J.S(m, "from") == "pc";
            fromIt |= !mine;
            var text = new TextBlock { Text = J.S(m, "text"), TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
            var when = new TextBlock { Text = (mine ? "You" : _tech) + "  " + J.S(m, "at"), FontSize = 11, Opacity = 0.7 };
            if (mine) { var fg = B("TextOnAccentFillColorPrimaryBrush", Colors.White); text.Foreground = fg; when.Foreground = fg; }
            var inner = new StackPanel { Spacing = 2 };
            inner.Children.Add(when); inner.Children.Add(text);
            _messages.Children.Add(new Border
            {
                Child = inner, CornerRadius = new CornerRadius(8), Padding = new Thickness(10, 6, 10, 6), MaxWidth = 260,
                HorizontalAlignment = mine ? HorizontalAlignment.Right : HorizontalAlignment.Left,
                Background = mine ? B("AccentFillColorDefaultBrush", Colors.SteelBlue) : B("CardBackgroundFillColorDefaultBrush", Colors.WhiteSmoke),
            });
        }
        if (fromIt)
        {
            if (!_chatOpen) OpenChat(true);                    // it opens by itself when IT writes
            else ScrollDown();
        }
        else ScrollDown();
    }

    private void ScrollDown()
    {
        if (_scroll is null) return;
        _scroll.UpdateLayout();
        _scroll.ChangeView(null, _scroll.ScrollableHeight, null, true);
    }

    private async Task Send()
    {
        if (_input is null || _send is null) return;
        string text = _input.Text.Trim();
        if (text.Length == 0) return;
        _send.IsEnabled = false;
        var r = await ServiceClient.Call(new JsonObject { ["cmd"] = "rc-chat", ["sid"] = _sid, ["text"] = text });
        _send.IsEnabled = _phase == "on";
        if (r.Ok) _input.Text = "";
        else if (_chatNote is not null) _chatNote.Text = "Not sent: " + r.Message;
    }

    private void CloseWindow(ref Window? w)
    {
        if (w is null) return;
        var x = w;
        w = null;
        try { x.Close(); } catch (Exception) { }
    }

    private void Quit()
    {
        _tick?.Stop(); _top?.Stop();
        VisualFx.Set(false);
        _quitting = true;
        CloseWindow(ref _ask); CloseWindow(ref _bar); CloseWindow(ref _chat);
        try { _instance?.ReleaseMutex(); } catch (ApplicationException) { }
        Application.Current.Exit();
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern uint GetDpiForWindow(IntPtr hwnd);

    private struct Point { public int X, Y; }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool GetCursorPos(out Point p);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern nint GetForegroundWindow();

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(nint hwnd, out uint pid);

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool AttachThreadInput(uint attach, uint to, bool on);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool BringWindowToTop(nint hwnd);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint hwnd);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hwnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
}
