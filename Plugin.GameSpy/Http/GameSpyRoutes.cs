using Plugin.GameSpy.Atlas;
using Plugin.GameSpy.Auth;
using Plugin.GameSpy.Sake;
using Plugin.GameSpy.Web;

namespace Plugin.GameSpy.Http;

/// <summary>
/// Which service answers a request, the same for both front ends. Paths are
/// the GameSpy SDK's: the older per-service hosts
/// (&lt;game&gt;.auth.pubsvs.gamespy.com, &lt;game&gt;.sake.gamespy.com) and the
/// later &lt;game&gt;.api.gamespy.net, whose Sake path has a /Public segment.
/// </summary>
internal static class GameSpyRoutes
{
    public const string AuthPath = "/AuthService/AuthService.asmx";
    public static readonly string[] SakePaths =
        ["/SakeStorageServer/StorageServer.asmx", "/SakeStorageServer/Public/StorageServer.asmx"];

    /// <summary>True when a service answered; false leaves the request to other routes.</summary>
    public static bool Dispatch(HttpExchange x)
    {
        if (x.Method == "POST" && x.Path.Equals(AuthPath, StringComparison.OrdinalIgnoreCase))
            return AuthService.Call(x);
        if (x.Method == "POST" && SakePaths.Any(p => x.Path.Equals(p, StringComparison.OrdinalIgnoreCase)))
            return SakeService.Call(x);
        if (x.Method == "POST" && x.Path.Equals(SubmissionService.Path, StringComparison.OrdinalIgnoreCase))
            return SubmissionService.Call(x);
        return TitleWebPages.Call(x);
    }

    // ServerApp HTTP listeners: the services' own paths, then everything else.
    [HTTP("POST", "/AuthService/AuthService.asmx")]
    public static bool Auth(ServerSender s) => AuthService.Call(SenderExchange.From(s));

    [HTTP("POST", "/SakeStorageServer/StorageServer.asmx")]
    [HTTP("POST", "/SakeStorageServer/Public/StorageServer.asmx")]
    public static bool Sake(ServerSender s) => SakeService.Call(SenderExchange.From(s));

    [HTTP("POST", "/ATLAS/SubmissionService/2.0/SubmissionService.asmx")]
    public static bool Atlas(ServerSender s) => SubmissionService.Call(SenderExchange.From(s));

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
    public static bool Any(ServerSender s) => Dispatch(SenderExchange.From(s));
}
