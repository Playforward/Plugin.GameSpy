using Plugin.GameSpy.Qr;
using Plugin.GameSpy.Sake;
using ServerShared.Controllers;
using ServerShared.EventArguments;
using ServerShared.Server;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Plugin.GameSpy.Sb;

/// <summary>
/// The SB v2 server browser (&lt;gamename&gt;.ms&lt;N&gt;.gamespy.com, TCP 28910): lists the servers the
/// QR2 master has registered. Every client request is a big-endian u16 length, then a type byte:
/// - 0x00, server list: the list, filtered with the request's SQL-like filter, with the requested keys.
/// - 0x02, send message: data for a listed server, forwarded over QR2 as a client message. This is
///   how a joining client starts NAT negotiation with a host.
/// - 0x01 (server info) and 0x03 (keepalive) are logged.
///
/// Replies are encrypted with <see cref="GoaCrypt"/>, keyed from the game's SecretKey, and need it.
/// Formats follow the GameSpy SDK's serverbrowsing (sbserverlist.c) and OpenSpy's SB v2.
/// </summary>
internal sealed class ServerBrowser
{
    private const byte RequestList = 0x00, RequestServerInfo = 0x01, RequestSendMessage = 0x02, RequestKeepAlive = 0x03;

    // Server entry flags.
    private const byte UnsolicitedUdp = 0x01, PrivateIp = 0x02, ConnectNegotiate = 0x04, IcmpIp = 0x08,
        NonstandardPort = 0x10, NonstandardPrivatePort = 0x20, HasKeys = 0x40;

    // List request options.
    private const uint OptNoServerList = 0x02, OptAlternateSourceIp = 0x08, OptLimitResultCount = 0x80;

    private readonly HashSet<int> _ports;
    private readonly ConcurrentDictionary<Guid, Connection> _connections = new();
    private readonly LogOnce _once = new(64);

    private sealed class Connection
    {
        public List<byte> Buffer { get; } = [];
        public GoaCrypt? Crypt { get; set; }
    }

    public ServerBrowser(GameSpySettings settings) => _ports = [.. settings.ServerBrowserPorts];

    public void Attach()
    {
        if (_ports.Count == 0)
            return;
        foreach (int port in _ports)
            if (!ServerController.Servers.Any(s => !s.IsUdp && s.Port == port))
                Log.Warning("[sb] ServerBrowserPorts has {Port} but ServerAppSettings.json has no TCP listener on it", port);
        CoreUnsecureSession.OnBytesReceived += OnBytes;
        CoreUnsecureSession.OnDisconnectedEvent += OnDisconnected;
        Log.Information("[sb] server browser on port(s) {Ports}", string.Join(", ", _ports.Order()));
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
        var connection = _connections.GetOrAdd(session.Id, _ => new Connection());
        lock (connection)
        {
            connection.Buffer.AddRange(e.Data.Span);
            while (connection.Buffer.Count >= 3)
            {
                int length = (connection.Buffer[0] << 8) | connection.Buffer[1];
                if (length < 3)
                {
                    Log.Warning("[sb] {Peer}: bad request length {Length}; closing", session.Socket?.RemoteEndPoint, length);
                    session.Disconnect();
                    return;
                }
                if (connection.Buffer.Count < length)
                    break;
                byte[] request = connection.Buffer.GetRange(0, length).ToArray();
                connection.Buffer.RemoveRange(0, length);
                try
                {
                    Handle(session, connection, request);
                }
                catch (Exception ex) when (ex is IndexOutOfRangeException or ArgumentException or FormatException)
                {
                    Log.Warning("[sb] {Peer}: malformed request type 0x{Type:X2} ({Message}); closing",
                        session.Socket?.RemoteEndPoint, request[2], ex.Message);
                    session.Disconnect();
                    return;
                }
            }
        }
    }

    private void Handle(CoreUnsecureSession session, Connection connection, byte[] request)
    {
        var peer = session.Socket?.RemoteEndPoint as IPEndPoint;
        switch (request[2])
        {
            case RequestList:
                List(session, connection, request, peer);
                break;
            case RequestSendMessage:
                SendMessage(request, peer);
                break;
            case RequestKeepAlive:
                break;
            default:
                if (_once.First($"type{request[2]}", () => { }))
                    Log.Information("[sb] {Peer}: request type 0x{Type:X2} not handled ({Len} bytes): {Hex}", peer, request[2],
                        request.Length, Convert.ToHexString(request.AsSpan(0, Math.Min(request.Length, 48))));
                break;
        }
    }

    /// <summary>
    /// List request: u16 length, 0x00, protocol version, encoding version, u32 game version, from-game\0,
    /// for-game\0, 8-byte challenge, filter\0, fields ("\key\key...")\0, u32 options, then a u32 source IP
    /// (option 0x08) and a u32 result limit (option 0x80).
    /// </summary>
    private void List(CoreUnsecureSession session, Connection connection, byte[] request, IPEndPoint? peer)
    {
        int at = 3 + 1 + 1 + 4;
        string fromGame = CString(request, ref at);
        string forGame = CString(request, ref at);
        byte[] challenge = request[at..(at + 8)];
        at += 8;
        string filter = CString(request, ref at);
        string fieldText = CString(request, ref at);
        uint options = at + 4 <= request.Length ? BinaryPrimitives.ReadUInt32BigEndian(request.AsSpan(at)) : 0;
        at += 4;
        if ((options & OptAlternateSourceIp) != 0)
            at += 4;
        int limit = int.MaxValue;
        if ((options & OptLimitResultCount) != 0 && at + 4 <= request.Length)
        {
            // Byte order differs between SDK builds (GCI PS3 sends 30 little-endian); take the plausible one.
            uint be = BinaryPrimitives.ReadUInt32BigEndian(request.AsSpan(at)), le = BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(at));
            limit = (int)Math.Min(Math.Min(be, le), int.MaxValue);
        }
        var fields = fieldText.Split('\\', StringSplitOptions.RemoveEmptyEntries);

        var game = GameSpyPlugin.Games.ByGameName(forGame);
        if (string.IsNullOrEmpty(game?.SecretKey))
        {
            Log.Warning("[sb] {Peer}: list for '{Game}', but no game.json gives its SecretKey; the list cannot be encrypted; closing",
                peer, forGame);
            session.Disconnect();
            return;
        }

        SakeFilter? where;
        try
        {
            where = SakeFilter.Parse(filter);
        }
        catch (FormatException ex)
        {
            Log.Warning("[sb] {Peer}: filter '{Filter}' not understood ({Message}); listing nothing", peer, filter, ex.Message);
            where = null;
            limit = 0;
        }
        var servers = (options & OptNoServerList) != 0 ? [] : QrResponder.Servers.Live(forGame)
            .Where(s => where is null || where.Matches(k => s.Keys.TryGetValue(k, out var v) ? v : null))
            .Take(limit)
            .ToList();

        var body = new MemoryStream();
        byte[] requesterIp = (peer?.Address.MapToIPv4() ?? IPAddress.Any).GetAddressBytes();
        body.Write(requesterIp);
        body.Write([0, 0]); // default query port: none, every entry carries its own
        body.WriteByte((byte)fields.Length);
        foreach (var f in fields)
        {
            body.WriteByte(0); // key type: string
            WriteCString(body, f);
        }
        body.WriteByte(0); // no popular-value table
        var local = (session.Socket?.LocalEndPoint as IPEndPoint)?.Address.MapToIPv4();
        foreach (var s in servers)
            WriteServer(body, s, fields, peer, local);
        body.Write([0, 0xFF, 0xFF, 0xFF, 0xFF]); // end of list

        byte[] payload = body.ToArray();
        var output = new MemoryStream();
        if (connection.Crypt is null)
        {
            // Clear header: (n ^ 0xEC), n bytes, (saltLength ^ 0xEA), salt.
            byte[] salt = RandomNumberGenerator.GetBytes(14);
            output.Write([0xEC ^ 2, 0, 0, (byte)(0xEA ^ salt.Length)]);
            output.Write(salt);
            connection.Crypt = GoaCrypt.ForList(challenge, game.SecretKey, salt);
        }
        connection.Crypt.Encrypt(payload);
        output.Write(payload);
        session.SendAsync(output.ToArray());
        Log.Information("[sb] {Peer}: list {From}->{For} filter \"{Filter}\": {Count} server(s){Names}",
            peer, fromGame, forGame, filter, servers.Count,
            servers.Count == 0 ? "" : " (" + string.Join(", ", servers.Select(s => $"'{s.Keys.GetValueOrDefault("hostname")}' {s.PublicEndPoint} " +
                    (s.Keys.GetValueOrDefault("natneg") != "1" || s.AcceptsUnsolicitedUdp == true ? "udp-query" : "icmp-ping"))) + ")");
    }

    private static void WriteServer(Stream body, QrServer s, string[] fields, IPEndPoint? requester, IPAddress? masterAddress)
    {
        var publicEp = s.PublicEndPoint;
        // A host on the master's own machine reports from loopback; remote requesters need an address they can reach.
        if (IPAddress.IsLoopback(publicEp.Address) && requester is not null && !IPAddress.IsLoopback(requester.Address) && masterAddress is not null)
            publicEp = new IPEndPoint(masterAddress, publicEp.Port);
        var privateIp = IPAddress.TryParse(s.Keys.GetValueOrDefault("localip0"), out var lip) ? lip : publicEp.Address;
        int privatePort = int.TryParse(s.Keys.GetValueOrDefault("localport"), out int lp) ? lp : publicEp.Port;
        bool natneg = s.Keys.GetValueOrDefault("natneg") == "1";
        // Clients query a server directly over UDP only with UnsolicitedUdp; without it they ICMP-ping the ICMP
        // address (GCI PS3 client 0x1bd084). A NatNeg host gets it once it has answered the master's probe.
        bool unsolicited = !natneg || s.AcceptsUnsolicitedUdp == true;

        byte flags = (byte)(HasKeys | PrivateIp | NonstandardPort | NonstandardPrivatePort | IcmpIp
                            | (natneg ? ConnectNegotiate : 0) | (unsolicited ? UnsolicitedUdp : 0));
        body.WriteByte(flags);
        body.Write(publicEp.Address.MapToIPv4().GetAddressBytes());
        body.Write([(byte)(publicEp.Port >> 8), (byte)publicEp.Port]);
        body.Write(privateIp.MapToIPv4().GetAddressBytes());
        body.Write([(byte)(privatePort >> 8), (byte)privatePort]);
        body.Write(publicEp.Address.MapToIPv4().GetAddressBytes()); // ICMP (traced) address
        foreach (var f in fields)
        {
            body.WriteByte(0xFF); // value follows inline, not from the popular-value table
            WriteCString(body, s.Keys.GetValueOrDefault(f, ""));
        }
    }

    /// <summary>Send-message request: u16 length, 0x02, server IP (4), server port (2, big-endian), data.</summary>
    private static void SendMessage(byte[] request, IPEndPoint? peer)
    {
        var target = new IPEndPoint(new IPAddress(request.AsSpan(3, 4)), BinaryPrimitives.ReadUInt16BigEndian(request.AsSpan(7)));
        byte[] data = request[9..];
        var server = QrResponder.Servers.Find(target);
        if (server is null)
        {
            Log.Warning("[sb] {Peer}: message for {Target}, which is not a registered server; dropped", peer, target);
            return;
        }
        QrResponder.SendClientMessage(server, data);
        Log.Information("[sb] {Peer}: {Len}-byte message forwarded to {Target} ('{Host}')", peer, data.Length,
            server.PublicEndPoint, server.Keys.GetValueOrDefault("hostname"));
    }

    private static string CString(byte[] b, ref int at)
    {
        int end = Array.IndexOf(b, (byte)0, at);
        if (end < 0)
            throw new FormatException("unterminated string");
        string s = Encoding.ASCII.GetString(b, at, end - at);
        at = end + 1;
        return s;
    }

    private static void WriteCString(Stream s, string text)
    {
        s.Write(Encoding.ASCII.GetBytes(text));
        s.WriteByte(0);
    }
}
