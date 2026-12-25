using System.Net.WebSockets;
using System.Text;
using System.Threading.Channels;

namespace ItInv.Agent.Remote;

/// <summary>The helper's WebSocket to the inventory's relay (as the session's device side). Sends go through one queue.</summary>
internal sealed class Link : IDisposable
{
    private readonly ClientWebSocket _ws = new();
    private readonly Channel<(byte[] Data, WebSocketMessageType Type)> _out = Channel.CreateUnbounded<(byte[], WebSocketMessageType)>(new UnboundedChannelOptions { SingleReader = true });
    private readonly CancellationTokenSource _stop = new();
    private Task? _sender;

    public async Task ConnectAsync(Uri url, string token, TimeSpan timeout)
    {
        _ws.Options.SetRequestHeader("Authorization", "Bearer " + token);
        // a dead network is noticed within about 20 s (the relay answers the pings), so the session can be picked up again
        _ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(5);
        _ws.Options.KeepAliveTimeout = TimeSpan.FromSeconds(15);
        using var cts = new CancellationTokenSource(timeout);
        await _ws.ConnectAsync(url, cts.Token);
        _sender = Task.Run(SendLoop);
    }

    public bool Open => _ws.State == WebSocketState.Open;

    public void SendText(string json) => _out.Writer.TryWrite((Encoding.UTF8.GetBytes(json), WebSocketMessageType.Text));
    public void SendBinary(byte[] data) => _out.Writer.TryWrite((data, WebSocketMessageType.Binary));

    private async Task SendLoop()
    {
        try
        {
            await foreach (var (data, type) in _out.Reader.ReadAllAsync(_stop.Token))
                await _ws.SendAsync(data, type, true, _stop.Token);
        }
        catch (Exception e) when (e is OperationCanceledException or WebSocketException or ObjectDisposedException) { }
    }

    /// <summary>Text messages from the viewer (or the relay) until the connection ends; returns why it ended.</summary>
    public async Task<string> ReceiveAsync(Action<string> onText)
    {
        var buf = new byte[16384];
        var msg = new MemoryStream();
        try
        {
            while (_ws.State == WebSocketState.Open)
            {
                var r = await _ws.ReceiveAsync(buf, _stop.Token);
                if (r.MessageType == WebSocketMessageType.Close) return "the relay closed the connection";
                if (msg.Length + r.Count > 65536) return "message too long";
                msg.Write(buf, 0, r.Count);
                if (!r.EndOfMessage) continue;
                if (r.MessageType == WebSocketMessageType.Text) onText(Encoding.UTF8.GetString(msg.GetBuffer(), 0, (int)msg.Length));
                msg.SetLength(0);
            }
            return "connection closed";
        }
        catch (OperationCanceledException) { return "stopped"; }
        catch (WebSocketException e) { Program.Log("relay: connection lost (" + e.WebSocketErrorCode + ")"); return "The connection was lost."; }
    }

    /// <summary>Send what is queued (up to 2 s), then close.</summary>
    public async Task CloseAsync()
    {
        _out.Writer.TryComplete();
        if (_sender is not null) await Task.WhenAny(_sender, Task.Delay(2000));
        try
        {
            using var cts = new CancellationTokenSource(2000);
            if (_ws.State == WebSocketState.Open) await _ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "", cts.Token);
        }
        catch (Exception e) when (e is OperationCanceledException or WebSocketException or ObjectDisposedException) { }
        _stop.Cancel();
    }

    public void Dispose()
    {
        _stop.Cancel();
        _ws.Dispose();
        _stop.Dispose();
    }
}
