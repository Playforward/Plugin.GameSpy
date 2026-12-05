using ServerShared.Titles;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Plugin.GameSpy.Games;

/// <summary>
/// One title's GameSpy facts, read from &lt;ResourceDir&gt;/gamespy/game.json
/// for every title in Configs/Titles.json whose ProtocolFamily is "gamespy".
/// Adding a game is a Titles.json entry plus this file; nothing in code
/// names a game. Unset optional fields take the plugin-wide defaults in
/// GameSpyConfig.json.
/// </summary>
public sealed class GameSpyGame
{
    /// <summary>
    /// GameSpy game names, as they appear as the first label of the
    /// game-specific hosts ("&lt;name&gt;.sake.gamespy.com",
    /// "&lt;name&gt;.auth.pubsvs.gamespy.com", "&lt;name&gt;.master.gamespy.com").
    /// A title can have several (one per platform or region).
    /// </summary>
    public List<string> GameNames { get; set; } = [];

    /// <summary>
    /// Other hosts this title talks to that do not start with a game name,
    /// such as a publisher's own web services. Requests to them are captured
    /// and answered from &lt;ResourceDir&gt;/gamespy/web/&lt;host&gt;/&lt;path&gt;.
    /// </summary>
    public List<string> WebHosts { get; set; } = [];

    /// <summary>
    /// The game's GameSpy secret key (6 characters, compiled into the game). QR2 uses it to check a
    /// server's challenge response and the server browser to encrypt lists. Unset: challenge responses
    /// are accepted unchecked.
    /// </summary>
    public string? SecretKey { get; set; }

    /// <summary>Overrides Auth.SignatureIntegerByteOrder for this game ("little" or "big").</summary>
    public string? SignatureIntegerByteOrder { get; set; }

    /// <summary>Overrides Sake.AcceptUnknownLoginTickets for this game.</summary>
    public bool? AcceptUnknownLoginTickets { get; set; }

    [JsonIgnore]
    public TitleDescriptor Title { get; internal set; } = null!;

    public override string ToString() => $"{Title} [{string.Join(", ", GameNames)}]";
}

/// <summary>Every <see cref="GameSpyGame"/>, indexed by game name and by web host.</summary>
internal sealed class GameCatalog
{
    public const string FileName = "game.json";

    private readonly Dictionary<string, GameSpyGame> _byGameName = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, GameSpyGame> _byWebHost = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<GameSpyGame> Games { get; }

    private GameCatalog(List<GameSpyGame> games)
    {
        Games = games;
        foreach (var game in games)
        {
            foreach (var name in game.GameNames)
                if (!_byGameName.TryAdd(name, game))
                    Log.Warning("[gamespy] game name '{Name}' is claimed by both {A} and {B}; keeping {A}",
                        name, _byGameName[name].Title, game.Title);
            foreach (var host in game.WebHosts)
                if (!_byWebHost.TryAdd(host, game))
                    Log.Warning("[gamespy] web host '{Host}' is claimed by both {A} and {B}; keeping {A}",
                        host, _byWebHost[host].Title, game.Title);
        }
    }

    public static GameCatalog Load()
    {
        var games = new List<GameSpyGame>();
        foreach (var title in TitleRegistry.All.Where(t =>
                     string.Equals(t.ProtocolFamily, "gamespy", StringComparison.OrdinalIgnoreCase)))
        {
            if (string.IsNullOrWhiteSpace(title.ResourceDir))
            {
                Log.Warning("[gamespy] {Title} has no ResourceDir, so no {File}; it cannot be recognised", title, FileName);
                continue;
            }
            var path = Path.Combine(Directory.GetCurrentDirectory(), title.ResourceDir, "gamespy", FileName);
            if (!File.Exists(path))
            {
                Log.Warning("[gamespy] {Title}: {Path} is missing; it cannot be recognised", title, path);
                continue;
            }
            GameSpyGame? game;
            try
            {
                game = JsonSerializer.Deserialize<GameSpyGame>(File.ReadAllText(path));
            }
            catch (JsonException e)
            {
                Log.Warning("[gamespy] {Path} is not valid: {Error}", path, e.Message);
                continue;
            }
            if (game is null)
                continue;
            game.Title = title;
            games.Add(game);
            Log.Information("[gamespy] serving {Game}; web hosts: {Hosts}", game,
                game.WebHosts.Count == 0 ? "none" : string.Join(", ", game.WebHosts));
        }
        if (games.Count == 0)
            Log.Warning("[gamespy] no title in Configs/{File} has ProtocolFamily \"gamespy\" and a {Game}; requests are captured but unattributed",
                TitleRegistry.ConfigFileName, FileName);
        return new GameCatalog(games);
    }

    public GameSpyGame? ByGameName(string name) => _byGameName.GetValueOrDefault(name);

    /// <summary>
    /// The game a request's Host belongs to: one of its <see cref="GameSpyGame.WebHosts"/>,
    /// or a host whose first label is one of its game names.
    /// </summary>
    public GameSpyGame? ForHost(string host)
    {
        if (host.Length == 0)
            return null;
        return _byWebHost.GetValueOrDefault(host) ?? ByGameName(host.Split('.')[0]);
    }
}
