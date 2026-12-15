using ServerShared.Controllers;
using ServerShared.EventArguments;
using ServerShared.Server;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Plugin.GameSpy.Qr;

/// <summary>
/// UDP on the QR2 port (27900, &lt;gamename&gt;.available.gamespy.com and
/// &lt;gamename&gt;.master.gamespy.com): the availability check, and the QR2
/// master that game servers (player hosts) register with:
/// 1. heartbeat (0x03): keys and players. A new server is sent a challenge (0x01).
/// 2. challenge response (0x01): checked against the game's SecretKey when game.json has one; the server
///    is then registered (0x0A) and listed by <see cref="Servers"/>.
/// 3. keepalives (0x08) and further heartbeats keep it listed; statechanged 2 removes it.
/// Packet layout follows the GameSpy SDK's qr2 and OpenSpy's qr/server/v2.
/// </summary>
internal sealed class QrResponder
{
    private const byte PacketChallenge = 0x01;
    private const byte PacketHeartbeat = 0x03;
    private const byte PacketKeepAlive = 0x08;
    private const byte PacketAvailable = 0x09;
    private const byte PacketClientRegistered = 0x0A;
    private const byte PacketClientMessage = 0x06;
    private const byte PacketEchoResponse = 0x05;
    private const byte PacketClientMessageAck = 0x07;
    private const int InstanceKeyLength = 4;

    public static QrServerList Servers { get; } = new();

    private readonly int _port;
    private readonly LogOnce _unhandled = new(64);

    public QrResponder(int port) => _port = port;

    public void Attach()
    {
        bool listening = ServerController.Servers.Any(s => s.IsUdp && s.Port == _port);
        if (!listening)
            Log.Warning("[qr] no UDP listener on {Port} in ServerAppSettings.json; availability checks will go unanswered", _port);
        CoreUdpSession.OnBytesReceived += OnBytes;
    }

    public void Detach() => CoreUdpSession.OnBytesReceived -= OnBytes;

    private void OnBytes(object? sender, SessionBytesReceivedEventArgs e)
    {
        if (sender is not CoreUdpSession session || session.Server.Port != _port)
            return;
        var data = e.Data.Span;
        if (data.Length < 1 + InstanceKeyLength)
            return;
        var from = session.EndPoint as IPEndPoint;
        switch (data[0])
        {
            case PacketAvailable:
                break;
            case PacketHeartbeat when from is not null:
                Heartbeat(session, from, data);
                return;
            case PacketChallenge when from is not null:
                ChallengeResponse(session, from, data);
                return;
            case PacketKeepAlive or PacketEchoResponse or PacketClientMessageAck when from is not null:
                if (Servers.Get(from) is { } known)
                    known.LastSeen = DateTime.UtcNow;
                return;
            default:
                if (_unhandled.First(data[0].ToString(), () => { }))
                    Log.Information("[qr] unhandled QR2 packet type 0x{Type:X2} from {From} ({Len} bytes): {Hex}",
                        data[0], session.EndPoint, data.Length, Convert.ToHexString(data[..Math.Min(data.Length, 64)]));
                return;
        }

        var rest = data[(1 + InstanceKeyLength)..];
        int nul = rest.IndexOf((byte)0);
        string gameName = Encoding.ASCII.GetString(nul < 0 ? rest : rest[..nul]);
        var game = GameSpyPlugin.Games.ByGameName(gameName);
        bool answerUnknown = GameSpyPlugin.Settings.AnswerUnknownAvailabilityChecks;
        if (game is null)
        {
            if (_unhandled.First("available:" + gameName, () => { }))
                Log.Warning("[qr] availability check for '{GameName}' from {From}: no game.json names it; {Action}",
                    gameName, session.EndPoint,
                    answerUnknown ? "answering anyway (AnswerUnknownAvailabilityChecks); add it to the game's GameNames"
                                  : "not answering");
            if (!answerUnknown)
                return;
        }
        // FE FD 09, then the disabled-services mask (big-endian); 0 = everything available.
        byte[] reply = [0xFE, 0xFD, PacketAvailable, 0, 0, 0, 0];
        session.SendAsync(reply);
        Log.Information("[qr] availability check for {Game} from {From}: available",
            game?.ToString() ?? $"unknown '{gameName}'", session.EndPoint);
    }

    private static void Heartbeat(CoreUdpSession session, IPEndPoint from, ReadOnlySpan<byte> data)
    {
        byte[] instanceKey = data[1..(1 + InstanceKeyLength)].ToArray();
        var rest = data[(1 + InstanceKeyLength)..];
        var keys = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        while (true)
        {
            int k = rest.IndexOf((byte)0);
            if (k <= 0) // empty key ends the server keys
            {
                rest = k == 0 ? rest[1..] : [];
                break;
            }
            string key = Encoding.ASCII.GetString(rest[..k]);
            rest = rest[(k + 1)..];
            int v = rest.IndexOf((byte)0);
            string value = Encoding.ASCII.GetString(v < 0 ? rest : rest[..v]);
            rest = v < 0 ? [] : rest[(v + 1)..];
            keys.TryAdd(key, value); // a later duplicate (an empty "gamename") must not hide the first
        }
        string gameName = keys.GetValueOrDefault("gamename", "");
        var game = GameSpyPlugin.Games.ByGameName(gameName);
        string state = keys.GetValueOrDefault("statechanged", "");

        if (state == "2")
        {
            if (Servers.Remove(from))
                Log.Information("[qr] {From} ({Game}) stopped hosting", from, game?.ToString() ?? gameName);
            return;
        }
        var server = Servers.GetOrAdd(from, gameName);
        bool isNew = !server.Registered && server.Challenge is null;
        server.GameName = gameName;
        server.InstanceKey = instanceKey;
        server.Keys = keys;
        server.PlayerAndTeamData = rest.ToArray();
        server.Udp = session;
        server.LastSeen = DateTime.UtcNow;
        if (isNew || state == "3")
            Log.Information("[qr] heartbeat from {From} ({Game}): '{Host}' {Map} {Type} {Players}/{Max} players, statechanged={State}",
                from, game?.ToString() ?? $"unknown '{gameName}'", keys.GetValueOrDefault("hostname"), keys.GetValueOrDefault("mapname"),
                keys.GetValueOrDefault("gametype"), keys.GetValueOrDefault("numplayers"), keys.GetValueOrDefault("maxplayers"), state);
        if (server.Registered)
            return;

        // FE FD 01, instance key, challenge, NUL.
        server.Challenge = QrChallenge.New(from);
        byte[] challenge = Encoding.ASCII.GetBytes(server.Challenge);
        byte[] reply = [0xFE, 0xFD, PacketChallenge, .. instanceKey, .. challenge, 0];
        session.SendAsync(reply);
    }

    private static void ChallengeResponse(CoreUdpSession session, IPEndPoint from, ReadOnlySpan<byte> data)
    {
        var server = Servers.Get(from);
        if (server?.Challenge is null)
        {
            Log.Information("[qr] challenge response from {From}, which was not challenged; ignoring", from);
            return;
        }
        var rest = data[(1 + InstanceKeyLength)..];
        int nul = rest.IndexOf((byte)0);
        string response = Encoding.ASCII.GetString(nul < 0 ? rest : rest[..nul]);
        var game = GameSpyPlugin.Games.ByGameName(server.GameName);
        if (string.IsNullOrEmpty(game?.SecretKey))
            Log.Information("[qr] {From}: no SecretKey for '{GameName}' in game.json; challenge response {Response} accepted unchecked",
                from, server.GameName, response);
        else if (response != QrChallenge.Response(server.Challenge, game.SecretKey))
            // Registered anyway: a wrong SecretKey must not stop hosting, but it breaks server-browser lists.
            Log.Warning("[qr] {From} ({Game}): challenge response {Response} does not match SecretKey (expected {Expected}); check game.json",
                from, game, response, QrChallenge.Response(server.Challenge, game.SecretKey));
        else
            Log.Information("[qr] {From}: challenge response matches the SecretKey", from);
        server.Registered = true;
        server.LastSeen = DateTime.UtcNow;
        byte[] reply = [0xFE, 0xFD, PacketClientRegistered, .. server.InstanceKey];
        session.SendAsync(reply);
        Log.Information("[qr] {From} registered as a {Game} server ('{Host}')", from,
            game?.ToString() ?? server.GameName, server.Keys.GetValueOrDefault("hostname"));
        if (server.AcceptsUnsolicitedUdp is null)
            _ = ProbeUnsolicitedAsync(server);
    }

    private const byte PacketQuery = 0x00;
    private const byte HostnameKeyId = 1;
    private static readonly TimeSpan ProbeWait = TimeSpan.FromSeconds(1);
    private const int ProbeAttempts = 3;

    /// <summary>
    /// Sends the server a QR2 query (FE FD 00, request id, one server key, no player or team keys) from a
    /// fresh UDP port, and records whether anything comes back from the server's address. The server browser
    /// marks servers that answer with the "unsolicited UDP" flag. Clients query those directly over UDP; for
    /// the rest they fall back to an ICMP ping (traced in the GCI PS3 client, 0x1bd084), which emulators
    /// cannot send. GameSpy's own master made the same reachability test.
    /// </summary>
    internal static async Task ProbeUnsolicitedAsync(QrServer server)
    {
        var target = server.PublicEndPoint.Address.IsIPv4MappedToIPv6
            ? new IPEndPoint(server.PublicEndPoint.Address.MapToIPv4(), server.PublicEndPoint.Port)
            : server.PublicEndPoint;
        bool answered = false;
        try
        {
            using var udp = new UdpClient(new IPEndPoint(target.AddressFamily == AddressFamily.InterNetworkV6
                ? IPAddress.IPv6Any : IPAddress.Any, 0));
            byte[] id = RandomNumberGenerator.GetBytes(4);
            byte[] query = [0xFE, 0xFD, PacketQuery, .. id, 1, HostnameKeyId, 0, 0];
            for (int attempt = 0; attempt < ProbeAttempts && !answered; attempt++)
            {
                await udp.SendAsync(query, target);
                using var wait = new CancellationTokenSource(ProbeWait);
                try
                {
                    while (!answered)
                    {
                        var reply = await udp.ReceiveAsync(wait.Token);
                        answered = reply.RemoteEndPoint.Port == target.Port
                                   && reply.RemoteEndPoint.Address.MapToIPv4().Equals(target.Address.MapToIPv4());
                    }
                }
                catch (OperationCanceledException) { }
            }
        }
        catch (SocketException ex)
        {
            Log.Information("[qr] {Server}: unsolicited-UDP probe failed to run: {Error}", target, ex.Message);
        }
        server.AcceptsUnsolicitedUdp = answered;
        Log.Information("[qr] {Server} ('{Host}') {Result} a query from a fresh port; listed {How}", target,
            server.Keys.GetValueOrDefault("hostname"), answered ? "answered" : "did not answer",
            answered ? "for direct UDP queries" : "for ICMP pings only");
    }

    /// <summary>
    /// Client message (0x06): FE FD 06, instance key, u32 message key, data. The server acks with 0x07 and
    /// the key. The server browser uses it to pass a joining client's NAT negotiation request to a host.
    /// </summary>
    public static void SendClientMessage(QrServer server, byte[] data)
    {
        if (server.Udp is null)
            return;
        uint key = ++server.NextMessageKey;
        byte[] packet = [0xFE, 0xFD, PacketClientMessage, .. server.InstanceKey,
            (byte)(key >> 24), (byte)(key >> 16), (byte)(key >> 8), (byte)key, .. data];
        server.Udp.SendAsync(packet);
    }
}
