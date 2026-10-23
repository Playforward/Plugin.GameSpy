using Plugin.GameSpy.Auth;
using Plugin.GameSpy.Sake;
using System.Text;

namespace Plugin.GameSpy.Web;

/// <summary>
/// Everything else a GameSpy game asks for over HTTP: its publisher's own
/// pages on the hosts its game.json lists under WebHosts, and any other path
/// on a host that starts with one of its game names. Nothing is known about
/// these in code, so each call is captured and answered from
/// &lt;ResourceDir&gt;/gamespy/web/&lt;host&gt;/&lt;path&gt;[.xml|.json|.txt|.bin]
/// (host and path lower-cased) once one has been written; until then it gets
/// <see cref="GameSpySettings.MissingResponseStatus"/>.
///
/// The routes match any path up to eight segments deep but decline any
/// request whose Host no game claims, so other plugins on the same listener
/// still get theirs.
/// </summary>
internal static class TitleWebPages
{
    private const string AuthPath = "/AuthService/AuthService.asmx";
    private const string SakePath = "/SakeStorageServer/StorageServer.asmx";

    [HTTP("GET", "/{p1}?{!args}")]
    [HTTP("POST", "/{p1}?{!args}")]
    [HTTP("GET", "/{p1}/{p2}?{!args}")]
    [HTTP("POST", "/{p1}/{p2}?{!args}")]
    [HTTP("GET", "/{p1}/{p2}/{p3}?{!args}")]
    [HTTP("POST", "/{p1}/{p2}/{p3}?{!args}")]
    [HTTP("GET", "/{p1}/{p2}/{p3}/{p4}?{!args}")]
    [HTTP("POST", "/{p1}/{p2}/{p3}/{p4}?{!args}")]
    [HTTP("GET", "/{p1}/{p2}/{p3}/{p4}/{p5}?{!args}")]
    [HTTP("POST", "/{p1}/{p2}/{p3}/{p4}/{p5}?{!args}")]
    [HTTP("GET", "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}?{!args}")]
    [HTTP("POST", "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}?{!args}")]
    [HTTP("GET", "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}?{!args}")]
    [HTTP("POST", "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}?{!args}")]
    [HTTP("GET", "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}?{!args}")]
    [HTTP("POST", "/{p1}/{p2}/{p3}/{p4}/{p5}/{p6}/{p7}/{p8}?{!args}")]
    public static bool Call(ServerSender s)
    {
        string path = s.Request.Url.Split('?')[0];
        // The service routes are registered too; this only makes the outcome
        // independent of which route the server tries first.
        if (s.Request.Method == "POST" && path.Equals(AuthPath, StringComparison.OrdinalIgnoreCase))
            return AuthService.Call(s);
        if (s.Request.Method == "POST" && path.Equals(SakePath, StringComparison.OrdinalIgnoreCase))
            return SakeService.Call(s);

        s.Headers.TryGetValue("host", out var host);
        host = (host ?? "").Split(':')[0];
        if (GameSpyPlugin.Games.ForHost(host) is null)
            return false;

        var call = HttpCall.From(s, "web");
        call.Capture();
        LogFields(call);

        string relative = path.Trim('/');
        var found = FindResponse(call, relative);
        if (found is null)
        {
            if (Missing.First($"{call.Host}/{relative}".ToLowerInvariant(), () => { }))
                Log.Warning("[web] no response for {Host}/{Path} yet: put one at {File}; answering {Status}",
                    call.Host, relative, ResponseBase(call, relative) ?? "(title has no ResourceDir)",
                    GameSpyPlugin.Settings.MissingResponseStatus);
            call.Respond(GameSpyPlugin.Settings.MissingResponseStatus, "text/plain", [], "no response file");
            return true;
        }
        var (body, contentType, file) = found.Value;
        call.Respond(200, contentType, body, file);
        return true;
    }

    private static string? ResponseBase(HttpCall call, string relative) =>
        call.Title is null || string.IsNullOrWhiteSpace(call.Title.ResourceDir)
            ? null
            : Path.Combine(call.Title.ResourceDir, "gamespy", "web", call.Host.ToLowerInvariant(), relative.ToLowerInvariant());

    /// <summary>Read fresh each time so an edited file is used on the client's next try.</summary>
    private static (byte[] Body, string ContentType, string Path)? FindResponse(HttpCall call, string relative)
    {
        var stem = ResponseBase(call, relative);
        if (stem is null || relative.Split('/').Contains(".."))
            return null;
        stem = Path.Combine(Directory.GetCurrentDirectory(), stem);
        foreach (var ext in new[] { "", ".xml", ".json", ".txt", ".bin" })
        {
            var file = stem + ext;
            if (File.Exists(file))
                return (File.ReadAllBytes(file), ContentTypeOf(file), file);
        }
        return null;
    }

    private static string ContentTypeOf(string file) => Path.GetExtension(file).ToLowerInvariant() switch
    {
        ".xml" => "text/xml; charset=utf-8",
        ".json" => "application/json; charset=utf-8",
        ".txt" or ".aspx" or ".asp" or ".php" => "text/plain; charset=utf-8",
        ".html" or ".htm" => "text/html; charset=utf-8",
        _ => "application/octet-stream",
    };

    /// <summary>Query and form fields, with the password- and token-like ones masked.</summary>
    private static void LogFields(HttpCall call)
    {
        var fields = new List<(string, string)>();
        int q = call.Path.IndexOf('?');
        if (q >= 0)
            fields.AddRange(Pairs(call.Path[(q + 1)..]));
        if (call.Body.Length > 0 && call.Body.All(b => b is >= 0x20 and < 0x7F or (byte)'\r' or (byte)'\n' or (byte)'\t'))
        {
            string text = Encoding.ASCII.GetString(call.Body);
            if (text.Contains('=') && !text.TrimStart().StartsWith('<'))
                fields.AddRange(Pairs(text));
            else
                Log.Debug("[web]   body: {Body}", text.Length > 2048 ? text[..2048] + " …" : text);
        }
        foreach (var (k, v) in fields)
            Log.Information("[web]   {Key} = {Value}", k,
                k.Contains("password", StringComparison.OrdinalIgnoreCase) || k.Contains("token", StringComparison.OrdinalIgnoreCase)
                    ? $"({v.Length} characters, not logged)" : v);
    }

    private static IEnumerable<(string, string)> Pairs(string s) =>
        s.Split('&', StringSplitOptions.RemoveEmptyEntries).Select(p =>
        {
            int eq = p.IndexOf('=');
            return eq < 0
                ? (Uri.UnescapeDataString(p), "")
                : (Uri.UnescapeDataString(p[..eq].Replace('+', ' ')), Uri.UnescapeDataString(p[(eq + 1)..].Replace('+', ' ')));
        });

    private static readonly LogOnce Missing = new(512);
}
