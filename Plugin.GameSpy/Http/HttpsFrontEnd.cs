using ServerShared.Controllers;
using ServerShared.EventArguments;
using ServerShared.Server;
using System.Collections.Concurrent;
using System.Net;
using System.Text;

namespace Plugin.GameSpy.Http;

/// <summary>
/// HTTPS for GameSpy's web services (https://&lt;game&gt;.api.gamespy.net and
/// the older auth/sake hosts) on <see cref="GameSpySettings.HttpsPorts"/>.
/// ServerApp hands a connection whose first byte is not an ASCII capital to
/// plugins as raw bytes, so a TLS hello lands here: SSL 3.0 is ended with
/// <see cref="Ssl3Server"/>, the HTTP/1.1 requests inside are parsed and go
/// to the same services as plain HTTP (<see cref="GameSpyRoutes"/>).
/// Anything that is not an SSL 3.0 hello (a browser's TLS 1.3, say) is closed.
/// </summary>
internal sealed class HttpsFrontEnd
{
    private readonly HashSet<int> _ports;
    private readonly Ssl3Credentials _credentials;
    private readonly ConcurrentDictionary<Guid, Connection> _connections = new();
    private readonly LogOnce _refused = new(64);

    public HttpsFrontEnd(GameSpySettings settings)
    {
        _ports = [.. settings.HttpsPorts];
        _credentials = Ssl3Credentials.LoadOrCreate(settings.HttpsKeyFile, settings.HttpsKeyBits);
    }

    public void Attach()
    {
        if (_ports.Count == 0)
            return;
        foreach (int port in _ports)
            if (!ServerController.Servers.Any(s => !s.IsUdp && s.Port == port))
                Log.Warning("[https] HttpsPorts has {Port} but ServerAppSettings.json has no TCP listener on it", port);
        CoreUnsecureSession.OnBytesReceived += OnBytes;
        CoreUnsecureSession.OnDisconnectedEvent += OnDisconnected;
        Log.Information("[https] SSL 3.0 (RC4) on port(s) {Ports}, {Bits}-bit server key",
            string.Join(", ", _ports.Order()), _credentials.Key.KeySize);
    }

    public void Detach()
    {
        CoreUnsecureSession.OnBytesReceived -= OnBytes;
        CoreUnsecureSession.OnDisconnectedEvent -= OnDisconnected;
        _connections.Clear();
    }

    private void OnDisconnected(object? sender, SessionGuidEventArgs e) => _connections.TryRemove(e.Id, out _);

    private void OnBytes(object? sender, SessionBytesReceivedEventArgs e)
    {
        if (sender is not CoreUnsecureSession session || !_ports.Contains(session.Server.Port))
            return;
        var remote = session.Socket?.RemoteEndPoint as IPEndPoint;
        var data = e.Data.Span;
        if (!_connections.TryGetValue(session.Id, out var connection))
        {
            if (!Ssl3Server.IsHello(data))
            {
                if (_refused.First(remote?.Address.ToString() ?? "?", () => { }))
                    Log.Information("[https] {Peer} did not open with an SSL 3.0 hello (first bytes {Hex}); closing. Later ones from this address are not logged",
                        remote, Convert.ToHexString(data[..Math.Min(data.Length, 6)]));
                session.Disconnect();
                return;
            }
            connection = _connections.GetOrAdd(session.Id, _ => new Connection(new Ssl3Server(_credentials), remote, session.Server.Port));
        }

        lock (connection)
        {
            try
            {
                bool wasOpen = connection.Tls.HandshakeComplete;
                byte[] plain = connection.Tls.Receive(data);
                Flush(session, connection);
                if (!wasOpen && connection.Tls.HandshakeComplete)
                    Log.Information("[https] {Peer}: handshake complete ({Negotiated})", remote, connection.Tls.Negotiated);
                if (connection.Tls.IsClosed)
                {
                    Log.Information("[https] {Peer}: client closed the SSL session{Alert}", remote,
                        connection.Tls.LastAlert is { } a ? $" (alert {a.Level}/{a.Description})" : "");
                    session.Disconnect();
                    return;
                }
                if (plain.Length > 0)
                {
                    connection.Http.AddRange(plain);
                    while (TryTakeRequest(connection, out var exchange))
                    {
                        if (!GameSpyRoutes.Dispatch(exchange))
                            exchange.Respond(404, "text/plain", Encoding.ASCII.GetBytes("not found"));
                        if (((TlsExchange)exchange).Close)
                        {
                            // "Connection: close" (what GameSpy's HTTP client sends): the client reads the
                            // response until the server closes, so the bytes go out before the socket shuts.
                            Flush(session, connection, wait: true);
                            session.Disconnect();
                            return;
                        }
                        Flush(session, connection);
                    }
                }
            }
            catch (InvalidDataException ex)
            {
                Log.Warning("[https] {Peer}: {Message}; closing ({State})", remote, ex.Message,
                    connection.Tls.HandshakeComplete ? "after handshake" : "during handshake");
                Flush(session, connection);
                session.Disconnect();
            }
        }
    }

    private static void Flush(CoreUnsecureSession session, Connection connection, bool wait = false)
    {
        byte[] output = connection.Tls.TakeOutput();
        if (output.Length == 0)
            return;
        if (wait)
            session.Send(output); // returns once the socket has the bytes, so a Disconnect after it cannot drop them
        else
            session.SendAsync(output);
    }

    /// <summary>One complete request off the front of the decrypted stream, if there is one.</summary>
    private static bool TryTakeRequest(Connection c, out HttpExchange exchange)
    {
        exchange = null!;
        var buf = c.Http;
        int headerEnd = IndexOf(buf, "\r\n\r\n"u8);
        if (headerEnd < 0)
            return false;
        string head = Encoding.ASCII.GetString(buf.GetRange(0, headerEnd).ToArray());
        var lines = head.Split("\r\n");
        var start = lines[0].Split(' ');
        if (start.Length < 3)
            throw new InvalidDataException($"bad HTTP request line '{lines[0]}'");
        var headers = HttpExchange.NewHeaders();
        foreach (var line in lines.Skip(1))
        {
            int colon = line.IndexOf(':');
            if (colon > 0)
                headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
        }

        int bodyStart = headerEnd + 4;
        int bodyLength;
        if (headers.TryGetValue("transfer-encoding", out var te) && te.Contains("chunked", StringComparison.OrdinalIgnoreCase))
        {
            int end = ChunkedEnd(buf, bodyStart);
            if (end < 0)
                return false;
            bodyLength = end - bodyStart;
        }
        else
        {
            bodyLength = headers.TryGetValue("content-length", out var cl) && int.TryParse(cl, out int n) ? n : 0;
            if (buf.Count < bodyStart + bodyLength)
                return false;
        }
        byte[] body = buf.GetRange(bodyStart, bodyLength).ToArray();
        buf.RemoveRange(0, bodyStart + bodyLength);
        bool close = headers.TryGetValue("connection", out var conn) && conn.Equals("close", StringComparison.OrdinalIgnoreCase);
        exchange = new TlsExchange(c, close)
        {
            Method = start[0],
            Url = start[1],
            Protocol = start[2],
            Headers = headers,
            Body = body,
        };
        return true;
    }

    /// <summary>Index just past a chunked body's last chunk and trailer, or -1 while incomplete.</summary>
    private static int ChunkedEnd(List<byte> buf, int at)
    {
        while (true)
        {
            int lineEnd = IndexOf(buf, "\r\n"u8, at);
            if (lineEnd < 0)
                return -1;
            string sizeText = Encoding.ASCII.GetString(buf.GetRange(at, lineEnd - at).ToArray()).Split(';')[0].Trim();
            if (!int.TryParse(sizeText, System.Globalization.NumberStyles.HexNumber, null, out int size))
                throw new InvalidDataException($"bad chunk size '{sizeText}'");
            at = lineEnd + 2;
            if (size == 0)
            {
                int trailerEnd = IndexOf(buf, "\r\n"u8, at);
                while (trailerEnd > at) // skip trailer headers
                {
                    at = trailerEnd + 2;
                    trailerEnd = IndexOf(buf, "\r\n"u8, at);
                }
                return trailerEnd < 0 ? -1 : trailerEnd + 2;
            }
            if (buf.Count < at + size + 2)
                return -1;
            at += size + 2;
        }
    }

    private static int IndexOf(List<byte> buf, ReadOnlySpan<byte> pattern, int from = 0)
    {
        for (int i = from; i + pattern.Length <= buf.Count; i++)
        {
            int k = 0;
            while (k < pattern.Length && buf[i + k] == pattern[k])
                k++;
            if (k == pattern.Length)
                return i;
        }
        return -1;
    }

    private sealed class Connection(Ssl3Server tls, IPEndPoint? remote, int port)
    {
        public Ssl3Server Tls { get; } = tls;
        public IPEndPoint? Remote { get; } = remote;
        public int Port { get; } = port;
        public List<byte> Http { get; } = [];
    }

    private sealed class TlsExchange(Connection connection, bool close) : HttpExchange
    {
        public override string Scheme => "https";

        /// <summary>The request asked for "Connection: close": the server closes once the response is out.</summary>
        public bool Close => close;

        public override void Respond(int status, string contentType, byte[] body)
        {
            var head = new StringBuilder()
                .Append("HTTP/1.1 ").Append(status).Append(' ').Append(Reason(status)).Append("\r\n")
                .Append("Content-Type: ").Append(contentType).Append("\r\n")
                .Append("Content-Length: ").Append(body.Length).Append("\r\n")
                .Append("Connection: ").Append(close ? "close" : "keep-alive").Append("\r\n\r\n");
            connection.Tls.Send([.. Encoding.ASCII.GetBytes(head.ToString()), .. body]);
        }

        private static string Reason(int status) => status switch
        {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            500 => "Internal Server Error",
            _ => "Status",
        };
    }
}
