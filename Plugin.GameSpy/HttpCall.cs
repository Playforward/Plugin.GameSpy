using Plugin.GameSpy.Games;
using ServerShared.Titles;
using System.Text;

namespace Plugin.GameSpy;

/// <summary>
/// One HTTP request to a GameSpy service or a game's own web host: the
/// de-chunked body, the game it belongs to, and its capture on disk.
/// </summary>
internal sealed class HttpCall
{
    public required ServerSender Sender { get; init; }

    /// <summary>"auth", "sake" or "web": the log tag and capture prefix.</summary>
    public required string Service { get; init; }

    public required byte[] Body { get; init; }

    /// <summary>The Host header without a port, or "" when the client sent none.</summary>
    public required string Host { get; init; }

    /// <summary>The game whose host this is, or null when no game.json claims it.</summary>
    public GameSpyGame? Game { get; private set; }

    public TitleDescriptor? Title => Game?.Title;

    /// <summary>The SOAPAction header without quotes, or "".</summary>
    public string SoapAction { get; private set; } = "";

    public string Path => Sender.Request.Url;

    private string? _captureStem;

    public override string ToString() => $"{Sender.Request.Method} {Host}{Path}";

    public static HttpCall From(ServerSender sender, string service)
    {
        sender.Headers.TryGetValue("host", out var host);
        host ??= "";
        int colon = host.IndexOf(':');
        if (colon >= 0)
            host = host[..colon];
        var call = new HttpCall
        {
            Sender = sender,
            Service = service,
            Body = DeChunk(sender, out _),
            Host = host,
        };
        if (sender.Headers.TryGetValue("soapaction", out var action))
            call.SoapAction = action.Trim().Trim('"');
        call.Game = GameSpyPlugin.Games.ForHost(host);
        if (call.Game is null && UnresolvedHosts.First(host, () => { }))
            Log.Warning("[{Service}] host '{Host}' is not a game name or web host in any game.json; serving it unattributed",
                service, host);
        return call;
    }

    private static readonly LogOnce UnresolvedHosts = new(64);

    /// <summary>Logs the request and writes it to the capture directory.</summary>
    public void Capture()
    {
        var request = Sender.Request;
        Log.Information("[{Service}] {Method} {Host}{Url} action={Action} title={Title} body={Len} bytes",
            Service, request.Method, Host, request.Url, SoapAction.Length == 0 ? "-" : SoapAction,
            Title?.ToString() ?? "?", Body.Length);

        var dir = GameSpyPlugin.Settings.CaptureDir;
        if (string.IsNullOrWhiteSpace(dir))
            return;
        try
        {
            Directory.CreateDirectory(dir);
            string what = SoapAction.Length > 0 ? SoapAction[(SoapAction.LastIndexOf('/') + 1)..] : request.Url;
            var stem = System.IO.Path.Combine(dir, $"{DateTime.UtcNow:yyyyMMdd-HHmmss-fff}_{Service}_{Sanitize(what)}");
            var head = new StringBuilder()
                .Append(request.Method).Append(' ').Append(request.Url).Append(' ').AppendLine(request.Protocol);
            foreach (var h in Sender.Headers.OrderBy(h => h.Key))
                head.Append(h.Key).Append(": ").AppendLine(h.Value);
            File.WriteAllText(stem + ".req.txt", head.ToString());
            File.WriteAllBytes(stem + ".req.bin", Body);
            _captureStem = stem;
        }
        catch (Exception e)
        {
            Log.Warning(e, "[{Service}] could not write capture to {Dir}", Service, dir);
        }
    }

    /// <summary>Sends <paramref name="body"/> and writes it beside the request's capture.</summary>
    public void Respond(int status, string contentType, byte[] body, string source)
    {
        Log.Information("[{Service}] {Call} <- {Status} {Source} ({Len} bytes)", Service, ToString(), status, source, body.Length);
        if (_captureStem is not null)
        {
            try
            {
                File.WriteAllText(_captureStem + ".resp.txt", $"{status} {contentType}\n# from {source}\n");
                File.WriteAllBytes(_captureStem + ".resp.bin", body);
            }
            catch (Exception e)
            {
                Log.Warning(e, "[{Service}] could not write response capture", Service);
            }
        }
        Sender.Response.Clear()
            .SetBegin(status)
            .SetHeader("Content-Type", contentType)
            .SetBody(body);
        Sender.SendResponse();
    }

    private static byte[] DeChunk(ServerSender sender, out string framing)
    {
        byte[] raw = sender.Request.BodyBytes;
        if (!sender.Headers.TryGetValue("transfer-encoding", out var te)
            || !te.Contains("chunked", StringComparison.OrdinalIgnoreCase))
        {
            framing = $"{raw.Length} bytes as sent";
            return raw;
        }
        var payload = ChunkedBody.Decode(raw, out var sizes);
        framing = payload is null ? "chunked framing did not decode" : $"de-chunked from {string.Join("+", sizes)}";
        return payload ?? raw;
    }

    private static string Sanitize(string s) =>
        string.Concat(s.Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' ? c : '_'));
}
