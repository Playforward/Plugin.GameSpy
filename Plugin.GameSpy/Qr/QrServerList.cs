using System.Collections.Concurrent;
using System.Net;

namespace Plugin.GameSpy.Qr;

/// <summary>One game server (usually a player's console) as its QR2 heartbeats describe it.</summary>
internal sealed class QrServer
{
    public required IPEndPoint PublicEndPoint { get; init; }
    public required string GameName { get; set; }
    public byte[] InstanceKey { get; set; } = [];
    /// <summary>Server keys in heartbeat order (hostname, mapname, numplayers, ...).</summary>
    public Dictionary<string, string> Keys { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>The player and team sections after the server keys, kept as sent.</summary>
    public byte[] PlayerAndTeamData { get; set; } = [];
    public string? Challenge { get; set; }
    public bool Registered { get; set; }
    /// <summary>The UDP session heartbeats arrive on; client messages to the server go out on it.</summary>
    public ServerShared.Server.CoreUdpSession? Udp { get; set; }
    /// <summary>Counter for client-message keys, which the server echoes in its ack.</summary>
    public uint NextMessageKey { get; set; }
    public DateTime LastSeen { get; set; } = DateTime.UtcNow;
    /// <summary>
    /// Whether the server answered a query the master sent from a port it had not talked to (see
    /// <see cref="QrResponder.ProbeUnsolicitedAsync"/>); null until that probe finishes.
    /// </summary>
    public bool? AcceptsUnsolicitedUdp { get; set; }
}

/// <summary>
/// The servers the QR2 master knows, keyed by the address their heartbeats come from. The server
/// browser lists the registered ones. A server is dropped when it says it is exiting
/// (statechanged 2) or stops sending heartbeats and keepalives.
/// </summary>
internal sealed class QrServerList
{
    private readonly ConcurrentDictionary<IPEndPoint, QrServer> _servers = new();

    public TimeSpan Timeout { get; init; } = TimeSpan.FromMinutes(5);

    public QrServer? Get(IPEndPoint from) => _servers.TryGetValue(from, out var s) ? s : null;

    public QrServer GetOrAdd(IPEndPoint from, string gameName) =>
        _servers.GetOrAdd(from, ep => new QrServer { PublicEndPoint = ep, GameName = gameName });

    /// <summary>
    /// A registered server by the address a client was given for it. Clients may have been given the
    /// master's own address in place of loopback (see ServerBrowser), so for a loopback host the port decides.
    /// </summary>
    public QrServer? Find(IPEndPoint advertised) =>
        _servers.TryGetValue(advertised, out var s) ? s
        : _servers.Values.FirstOrDefault(s => s.Registered && s.PublicEndPoint.Port == advertised.Port
                                              && IPAddress.IsLoopback(s.PublicEndPoint.Address));

    public bool Remove(IPEndPoint from) => _servers.TryRemove(from, out _);

    /// <summary>Registered servers of one game that are still alive.</summary>
    public List<QrServer> Live(string gameName)
    {
        var cutoff = DateTime.UtcNow - Timeout;
        foreach (var (ep, s) in _servers)
            if (s.LastSeen < cutoff)
                _servers.TryRemove(ep, out _);
        return _servers.Values
            .Where(s => s.Registered && s.GameName.Equals(gameName, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }
}
