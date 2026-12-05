namespace Plugin.GameSpy.Http;

/// <summary>
/// One HTTP request and its single response, whichever front end it came
/// through: ServerApp's HTTP listeners (<see cref="SenderExchange"/>) or the
/// SSL 3.0 listener this plugin runs itself (<see cref="HttpsFrontEnd"/>).
/// The services only see this, so the same code answers http and https.
/// </summary>
internal abstract class HttpExchange
{
    public required string Method { get; init; }

    /// <summary>Path and query, as sent.</summary>
    public required string Url { get; init; }

    public required string Protocol { get; init; }

    /// <summary>Header values by name, case-insensitive.</summary>
    public required IReadOnlyDictionary<string, string> Headers { get; init; }

    /// <summary>The body as it arrived (still chunked if the client chunked it).</summary>
    public required byte[] Body { get; init; }

    /// <summary>"http" or "https", for logs.</summary>
    public abstract string Scheme { get; }

    public abstract void Respond(int status, string contentType, byte[] body);

    public string Path => Url.Split('?')[0];

    public static Dictionary<string, string> NewHeaders() => new(StringComparer.OrdinalIgnoreCase);
}

/// <summary>A request ServerApp's HTTP listener routed here.</summary>
internal sealed class SenderExchange : HttpExchange
{
    private readonly ServerSender _sender;

    private SenderExchange(ServerSender sender) => _sender = sender;

    public override string Scheme => "http";

    public static SenderExchange From(ServerSender sender)
    {
        var headers = NewHeaders();
        foreach (var (k, v) in sender.Headers)
            headers[k] = v;
        return new SenderExchange(sender)
        {
            Method = sender.Request.Method,
            Url = sender.Request.Url,
            Protocol = sender.Request.Protocol,
            Headers = headers,
            Body = sender.Request.BodyBytes,
        };
    }

    public override void Respond(int status, string contentType, byte[] body)
    {
        _sender.Response.Clear()
            .SetBegin(status)
            .SetHeader("Content-Type", contentType)
            .SetBody(body);
        _sender.SendResponse();
    }
}
