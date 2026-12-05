using ModdableWebServer.Interfaces;
using Plugin.GameSpy.Accounts;
using Plugin.GameSpy.Auth;
using Plugin.GameSpy.Capture;
using Plugin.GameSpy.Http;
using Plugin.GameSpy.Games;
using Plugin.GameSpy.Qr;
using Plugin.GameSpy.Sb;
using Plugin.GameSpy.Nn;
using Plugin.GameSpy.Sake;
using ServerShared.Controllers;
using ServerShared.Plugins;
using System.Reflection;

namespace Plugin.GameSpy;

/// <summary>
/// Local stand-in for GameSpy's web services: AuthService (login
/// certificates), Sake (record storage), the QR2 availability check, and
/// each game's own pages on the hosts it lists. Which games are served
/// comes from title data (see <see cref="GameSpyGame"/>), not code. See
/// docs/PROTOCOL.md.
/// </summary>
public class GameSpyPlugin : ServerPlugin<GameSpySettings>
{
    internal static GameSpySettings Settings { get; private set; } = new();
    internal static GameCatalog Games { get; private set; } = null!;
    internal static ProfileStore Profiles { get; private set; } = null!;
    internal static AuthKeys Keys { get; private set; } = null!;
    internal static SakeStore Sake { get; private set; } = null!;

    private QrResponder? _qr;
    private RawCapture? _raw;
    private HttpsFrontEnd? _https;
    private ServerBrowser? _sb;
    private NatNegServer? _natneg;

    public override uint Priority => 10;

    public override string Name => "GameSpy";

    public override void Start()
    {
        Settings = Config;
        Games = GameCatalog.Load();

        Directory.CreateDirectory(Settings.DataDir);
        Keys = AuthKeys.LoadOrCreate(Settings.Auth);
        Profiles = new ProfileStore(Path.Combine(Settings.DataDir, "profiles.json"));
        Sake = new SakeStore(Path.Combine(Settings.DataDir, "sake"));

        int listeners = 0;
        foreach (var server in ServerController.Servers)
        {
            if (server.Server is IHttpServer http)
            {
                http.HTTPAttributeToMethods.Merge(Assembly.GetExecutingAssembly());
                listeners++;
            }
        }
        Log.Information("[gamespy] routes registered on {Count} HTTP listener(s)", listeners);

        _qr = new QrResponder(Settings.QrPort);
        _qr.Attach();

        _raw = new RawCapture(Settings);
        _raw.Attach();

        _https = new HttpsFrontEnd(Settings);
        _https.Attach();
        _sb = new ServerBrowser(Settings);
        _sb.Attach();
        _natneg = new NatNegServer(Settings.NatNegPort);
        _natneg.Attach();
    }

    public override void Stop()
    {
        _https?.Detach();
        _sb?.Detach();
        _natneg?.Detach();
        _raw?.Detach();
        _qr?.Detach();
        Profiles?.Save();
        Sake?.SaveAll();
    }
}
