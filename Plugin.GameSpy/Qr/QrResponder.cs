using ServerShared.Controllers;
using ServerShared.EventArguments;
using ServerShared.Server;
using System.Net;
using System.Text;

namespace Plugin.GameSpy.Qr;

/// <summary>
/// UDP on the QR2 port (27900, &lt;gamename&gt;.available.gamespy.com and
/// &lt;gamename&gt;.master.gamespy.com). For now only the availability check
/// is answered: GameSpy SDK games send it before any online call and may
/// treat silence as "GameSpy is down". Other QR2 packets (server
/// heartbeats) are logged once per type so they can be added when a game
/// needs them. Packet layout follows OpenSpy's qr/server/v2.
/// </summary>
internal sealed class QrResponder
{
    private const byte PacketAvailable = 0x09;
    private const int InstanceKeyLength = 4;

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
        if (data[0] != PacketAvailable)
        {
            if (_unhandled.First(data[0].ToString(), () => { }))
                Log.Information("[qr] unhandled QR2 packet type 0x{Type:X2} from {From} ({Len} bytes): {Hex}",
                    data[0], session.EndPoint, data.Length, Convert.ToHexString(data[..Math.Min(data.Length, 64)]));
            return;
        }

        var rest = data[(1 + InstanceKeyLength)..];
        int nul = rest.IndexOf((byte)0);
        string gameName = Encoding.ASCII.GetString(nul < 0 ? rest : rest[..nul]);
        var game = GameSpyPlugin.Games.ByGameName(gameName);
        if (game is null)
        {
            if (_unhandled.First("available:" + gameName, () => { }))
                Log.Warning("[qr] availability check for '{GameName}' from {From}: no game.json names it; not answering",
                    gameName, session.EndPoint);
            return;
        }
        // FE FD 09, then the disabled-services mask (big-endian); 0 = everything available.
        byte[] reply = [0xFE, 0xFD, PacketAvailable, 0, 0, 0, 0];
        session.SendAsync(reply);
        Log.Information("[qr] availability check for {Game} from {From}: available", game, session.EndPoint);
    }
}
