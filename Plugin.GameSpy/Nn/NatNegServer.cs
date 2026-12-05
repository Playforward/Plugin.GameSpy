using ServerShared.Controllers;
using ServerShared.EventArguments;
using ServerShared.Server;
using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace Plugin.GameSpy.Nn;

/// <summary>
/// GameSpy NAT negotiation (natneg1/2/3.gamespy.com, UDP 27901): introduces two peers that want a
/// direct UDP path, usually a joining client and a host it picked from the server browser (the
/// browser passes the cookie to the host as a QR2 client message).
///
/// Every packet: magic FD FC 1E 66 6A B2, version, type, cookie (u32, big-endian), body.
/// - INIT (0): body = port type (0 game socket, 1-3 negotiation socket to natneg1-3), client index
///   (0/1), use-game-port, local IP (4), local port (2), and from version 3 the game name.
///   Answered with INITACK (1). Once both client indexes of a cookie have checked in, each gets
///   CONNECT (5): partner IP (4), partner port (2), got-your-data, finished (0 = no error).
/// - CONNECT_ACK (6): logged. REPORT (13), the client's result: acked with REPORT_ACK (14).
/// - ADDRESS_CHECK (10): answered with ADDRESS_REPLY (11), with the address seen in the local IP/port slots.
/// - NATIFY_REQUEST (12): answered with ERTTEST (2). Only this one address answers, so the client's NAT
///   detection sees no filtering.
/// - PREINIT (15): acked with PREINIT_ACK (16), state 2 (ready) once the partner has sent one.
/// Layout from the GameSpy SDK's natneg (nninternal.h) and OpenSpy's NatNeg server.
/// </summary>
internal sealed class NatNegServer
{
    private static readonly byte[] Magic = [0xFD, 0xFC, 0x1E, 0x66, 0x6A, 0xB2];
    private const int HeaderSize = 12;

    private const byte Init = 0, InitAck = 1, ErtTest = 2, ErtAck = 3, Connect = 5, ConnectAck = 6, ConnectPing = 7,
        AddressCheck = 10, AddressReply = 11, NatifyRequest = 12, Report = 13, ReportAck = 14, PreInit = 15, PreInitAck = 16;

    private const byte PortGame = 0, PortNn1 = 1;

    private readonly int _port;
    private readonly ConcurrentDictionary<uint, Negotiation> _negotiations = new();
    private readonly LogOnce _once = new(64);

    private sealed class Client
    {
        public byte Version;
        public bool UseGamePort;
        public string GameName = "";
        public IPEndPoint? LocalAddress;
        /// <summary>Address and UDP session each port type's INIT came from.</summary>
        public readonly Dictionary<byte, (IPEndPoint From, CoreUdpSession Session)> Ports = [];
        public bool PreInit;

        /// <summary>Where a partner should send: the game socket if the client negotiates for it, else the NN1 socket.</summary>
        public IPEndPoint? Reachable =>
            (UseGamePort && Ports.TryGetValue(PortGame, out var g)) ? g.From
            : Ports.TryGetValue(PortNn1, out var n) ? n.From
            : Ports.Values.Select(p => p.From).FirstOrDefault();

        /// <summary>Where this client's negotiator listens for CONNECT: the NN1 socket, else whatever it used.</summary>
        public (IPEndPoint From, CoreUdpSession Session)? ConnectTarget =>
            Ports.TryGetValue(PortNn1, out var n) ? n : Ports.Count > 0 ? Ports.Values.First() : null;

        public bool Ready => Ports.ContainsKey(PortNn1) && (!UseGamePort || Ports.ContainsKey(PortGame));
    }

    private sealed class Negotiation
    {
        public readonly Client?[] Clients = new Client?[2];
        public DateTime Started = DateTime.UtcNow;
        public bool Connected;
    }

    public NatNegServer(int port) => _port = port;

    public void Attach()
    {
        if (_port <= 0)
            return;
        if (!ServerController.Servers.Any(s => s.IsUdp && s.Port == _port))
            Log.Warning("[natneg] no UDP listener on {Port} in ServerAppSettings.json; NAT negotiation will go unanswered", _port);
        CoreUdpSession.OnBytesReceived += OnBytes;
        Log.Information("[natneg] NAT negotiation on UDP {Port}", _port);
    }

    public void Detach() => CoreUdpSession.OnBytesReceived -= OnBytes;

    private void OnBytes(object? sender, SessionBytesReceivedEventArgs e)
    {
        if (sender is not CoreUdpSession session || session.Server.Port != _port || session.EndPoint is not IPEndPoint from)
            return;
        byte[] p = e.Data.ToArray();
        if (p.Length < HeaderSize || !p.AsSpan(0, 6).SequenceEqual(Magic))
        {
            if (_once.First("garbage:" + from.Address, () => { }))
                Log.Information("[natneg] {From}: not a NatNeg packet ({Len} bytes); ignoring", from, p.Length);
            return;
        }
        byte version = p[6], type = p[7];
        uint cookie = (uint)(p[8] << 24 | p[9] << 16 | p[10] << 8 | p[11]);
        PruneOld();
        switch (type)
        {
            case Init when p.Length >= HeaderSize + 9:
                OnInit(session, from, p, version, cookie);
                break;
            case AddressCheck when p.Length >= HeaderSize + 9:
            {
                byte[] reply = PacketWith(version, AddressReply, cookie, p.AsSpan(HeaderSize, 3), Ip(from.Address), Port(from.Port));
                session.SendAsync(reply);
                Log.Information("[natneg] {From}: address check (port type {PortType}) -> {Seen}", from, p[HeaderSize], from);
                break;
            }
            case NatifyRequest when p.Length >= HeaderSize + 9:
            {
                byte[] reply = PacketWith(version, ErtTest, cookie, p.AsSpan(HeaderSize, 9));
                session.SendAsync(reply);
                Log.Information("[natneg] {From}: NAT-type request (port type {PortType}); ERT test sent from the same address",
                    from, p[HeaderSize]);
                break;
            }
            case Report when p.Length >= HeaderSize + 3:
            {
                byte[] reply = p.ToArray();
                reply[7] = ReportAck;
                session.SendAsync(reply.AsSpan(0, Math.Min(reply.Length, HeaderSize + 61)).ToArray());
                int natType = p.Length >= HeaderSize + 7 ? BitConverterBE(p, HeaderSize + 3) : -1;
                string game = p.Length > HeaderSize + 11 ? CString(p, HeaderSize + 11) : "";
                Log.Information("[natneg] cookie {Cookie:X8} client {Index}: report result={Result} ({Outcome}) natType={Nat} game='{Game}'",
                    cookie, p[HeaderSize + 1], p[HeaderSize + 2], p[HeaderSize + 2] == 1 ? "connected" : "failed", natType, game);
                break;
            }
            case PreInit when p.Length >= HeaderSize + 6:
                OnPreInit(session, from, p, version, cookie);
                break;
            case ConnectAck:
                Log.Information("[natneg] cookie {Cookie:X8} client {Index}: CONNECT acknowledged from {From}",
                    cookie, p.Length > HeaderSize + 1 ? p[HeaderSize + 1] : -1, from);
                break;
            case ErtAck or ConnectPing:
                break;
            default:
                if (_once.First("type" + type, () => { }))
                    Log.Information("[natneg] {From}: packet type {Type} not handled ({Len} bytes): {Hex}",
                        from, type, p.Length, Convert.ToHexString(p.AsSpan(0, Math.Min(p.Length, 48))));
                break;
        }
    }

    private void OnInit(CoreUdpSession session, IPEndPoint from, byte[] p, byte version, uint cookie)
    {
        byte portType = p[HeaderSize], index = p[HeaderSize + 1];
        bool useGamePort = p[HeaderSize + 2] != 0;
        if (index > 1)
        {
            Log.Warning("[natneg] {From}: INIT with client index {Index}; only 0 and 1 exist", from, index);
            return;
        }
        var local = new IPEndPoint(new IPAddress(p.AsSpan(HeaderSize + 3, 4)), p[HeaderSize + 7] << 8 | p[HeaderSize + 8]);
        string gameName = p.Length > HeaderSize + 9 ? CString(p, HeaderSize + 9) : "";

        // INITACK: the header, then the INIT body without the game name.
        session.SendAsync(PacketWith(version, InitAck, cookie, p.AsSpan(HeaderSize, 9)));

        var negotiation = _negotiations.GetOrAdd(cookie, _ => new Negotiation());
        lock (negotiation)
        {
            var client = negotiation.Clients[index] ??= new Client();
            bool firstPort = !client.Ports.ContainsKey(portType);
            client.Version = version;
            client.UseGamePort = useGamePort;
            client.LocalAddress = local;
            if (gameName.Length > 0)
                client.GameName = gameName;
            client.Ports[portType] = (from, session);
            if (firstPort)
                Log.Information("[natneg] cookie {Cookie:X8} client {Index} '{Game}': INIT port type {PortType} from {From} (local {Local}, game port {UseGame})",
                    cookie, index, client.GameName, portType, from, local, useGamePort);

            var (a, b) = (negotiation.Clients[0], negotiation.Clients[1]);
            if (a is null || b is null || !a.Ready || !b.Ready)
                return;
            if (negotiation.Connected && !firstPort)
            {
                // A repeated INIT after CONNECT went out: that CONNECT was probably lost; send this client's again.
                SendConnect(cookie, negotiation.Clients[index]!, negotiation.Clients[1 - index]!, index);
                return;
            }
            if (negotiation.Connected)
                return;
            negotiation.Connected = true;
            SendConnect(cookie, a, b, 0);
            SendConnect(cookie, b, a, 1);
        }
    }

    private void SendConnect(uint cookie, Client to, Client partner, int index)
    {
        if (to.ConnectTarget is not { } target || partner.Reachable is not { } remote)
            return;
        remote = Translate(remote, target.From.Address);
        byte[] connect = Packet(to.Version, Connect, cookie, Ip(remote.Address), Port(remote.Port), new byte[] { 0x42, 0 });
        target.Session.SendAsync(connect);
        Log.Information("[natneg] cookie {Cookie:X8}: CONNECT to client {Index} at {To}: partner {Partner}",
            cookie, index, target.From, remote);
    }

    private void OnPreInit(CoreUdpSession session, IPEndPoint from, byte[] p, byte version, uint cookie)
    {
        byte index = p[HeaderSize];
        if (index > 1)
            return;
        var negotiation = _negotiations.GetOrAdd(cookie, _ => new Negotiation());
        byte state;
        lock (negotiation)
        {
            (negotiation.Clients[index] ??= new Client()).PreInit = true;
            state = negotiation.Clients[1 - index]?.PreInit == true ? (byte)2 : (byte)0;
        }
        byte[] body = p.AsSpan(HeaderSize, 6).ToArray();
        body[1] = state;
        session.SendAsync(PacketWith(version, PreInitAck, cookie, body));
        Log.Information("[natneg] cookie {Cookie:X8} client {Index}: PREINIT from {From} -> state {State}", cookie, index, from, state);
    }

    private void PruneOld()
    {
        var cutoff = DateTime.UtcNow - TimeSpan.FromMinutes(2);
        foreach (var (cookie, n) in _negotiations)
            if (n.Started < cutoff)
                _negotiations.TryRemove(cookie, out _);
    }

    /// <summary>
    /// A peer on this machine reports from loopback. A partner elsewhere needs an address of this machine
    /// it can reach: the local IPv4 address sharing the most leading bits with the partner's.
    /// </summary>
    private static IPEndPoint Translate(IPEndPoint address, IPAddress recipient)
    {
        if (!IPAddress.IsLoopback(address.Address) || IPAddress.IsLoopback(recipient))
            return address;
        var best = LocalAddresses().OrderByDescending(a => CommonPrefix(a, recipient)).FirstOrDefault();
        return best is null ? address : new IPEndPoint(best, address.Port);
    }

    private static IEnumerable<IPAddress> LocalAddresses() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(u => u.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork);

    private static int CommonPrefix(IPAddress a, IPAddress b)
    {
        byte[] x = a.GetAddressBytes(), y = b.MapToIPv4().GetAddressBytes();
        int bits = 0;
        for (int i = 0; i < 4; i++)
        {
            int diff = x[i] ^ y[i];
            if (diff == 0) { bits += 8; continue; }
            bits += System.Numerics.BitOperations.LeadingZeroCount((uint)diff) - 24;
            break;
        }
        return bits;
    }

    private static byte[] Packet(byte version, byte type, uint cookie, params ReadOnlySpan<byte[]> parts)
    {
        var b = new List<byte>(Magic) { version, type, (byte)(cookie >> 24), (byte)(cookie >> 16), (byte)(cookie >> 8), (byte)cookie };
        foreach (var part in parts)
            b.AddRange(part);
        return [.. b];
    }

    private static byte[] PacketWith(byte version, byte type, uint cookie, ReadOnlySpan<byte> body, params ReadOnlySpan<byte[]> more)
    {
        byte[] head = Packet(version, type, cookie);
        var b = new List<byte>(head);
        b.AddRange(body.ToArray());
        foreach (var part in more)
            b.AddRange(part);
        return [.. b];
    }

    private static byte[] Ip(IPAddress a) => a.MapToIPv4().GetAddressBytes();
    private static byte[] Port(int port) => [(byte)(port >> 8), (byte)port];
    private static int BitConverterBE(byte[] b, int at) => b[at] << 24 | b[at + 1] << 16 | b[at + 2] << 8 | b[at + 3];

    private static string CString(byte[] b, int at)
    {
        int end = Array.IndexOf(b, (byte)0, at);
        return Encoding.ASCII.GetString(b, at, (end < 0 ? b.Length : end) - at);
    }
}
