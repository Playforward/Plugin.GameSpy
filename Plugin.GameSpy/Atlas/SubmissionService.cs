using Plugin.GameSpy.Auth;
using Plugin.GameSpy.Http;
using System.Collections.Concurrent;
using System.Xml.Linq;

namespace Plugin.GameSpy.Atlas;

/// <summary>
/// ATLAS 2.0 SubmissionService (https://&lt;gamename&gt;.api.gamespy.net/ATLAS/SubmissionService/2.0/SubmissionService.asmx):
/// competition sessions that match results are reported against.
/// - CreateSession / CreateMatchlessSession: the host opens a session and gets its session id (csid) and
///   its own connection id (ccid).
/// - SetReportIntention: each player in the session gets a ccid and says whether its report is
///   authoritative.
/// - SubmitReport: a player's match report, stored as sent.
///
/// Every call but SubmitReport carries the login certificate and proof (see <see cref="LoginCertificate"/>).
/// Response shape, from the GCI PS3 1.06 parsers (0x1c8d34, 0x1c8b80, 0x1c89c0):
/// &lt;{Method}Response&gt;&lt;{Method}Result&gt; with an int &lt;result&gt; (0 = success), plus &lt;csid&gt; and
/// &lt;ccid&gt; (strings, at most 255 characters) where the method returns them.
/// GameSpy's own id format is unknown; GUIDs are used.
/// </summary>
internal static class SubmissionService
{
    public const string Path = "/ATLAS/SubmissionService/2.0/SubmissionService.asmx";
    private static readonly XNamespace Ns = "http://gamespy.net/atlas/services/submissionservice/";

    // Result codes: 0 is success; the others follow the SDK's SCResult order as far as it is known.
    private const int ResultSuccess = 0;
    private const int ResultInvalidCertificate = 1;
    private const int ResultUnknownSession = 2;

    private sealed class Session
    {
        public required string Csid { get; init; }
        public required int GameId { get; init; }
        public required int HostProfile { get; init; }
        public bool Matchless { get; init; }
        public DateTime Created { get; } = DateTime.UtcNow;
        public ConcurrentDictionary<string, (int Profile, bool Authoritative)> Connections { get; } = new();
    }

    private static readonly ConcurrentDictionary<string, Session> Sessions = new(StringComparer.OrdinalIgnoreCase);

    public static bool Call(HttpExchange x)
    {
        var call = HttpCall.From(x, "atlas");
        call.Capture();
        string method = call.SoapAction.Length > 0 ? call.SoapAction[(call.SoapAction.LastIndexOf('/') + 1)..] : "";
        var op = Soap.Operation(call.Body);

        if (method == "SubmitReport" && op is null)
        {
            // The report itself, binary: kept for when the stats it carries are processed.
            StoreReport(call, null);
            call.Respond(200, Soap.ContentType, Soap.Envelope(Result(method, ResultSuccess)), method);
            return true;
        }
        if (op is null)
        {
            call.Respond(400, Soap.ContentType, [], "not a SOAP envelope");
            return true;
        }
        method = op.Name.LocalName;
        XElement response = method switch
        {
            "CreateSession" => CreateSession(op, call, matchless: false),
            "CreateMatchlessSession" => CreateSession(op, call, matchless: true),
            "SetReportIntention" => SetReportIntention(op, call),
            "SubmitReport" => SubmitReport(op, call),
            _ => null!,
        };
        if (response is null)
        {
            Log.Warning("[atlas] {Method} is not implemented; answering 400", method);
            call.Respond(400, Soap.ContentType, [], "not implemented");
            return true;
        }
        call.Respond(200, Soap.ContentType, Soap.Envelope(response), method);
        return true;
    }

    private static XElement Result(string method, int result, params XElement[] fields) =>
        new(Ns + $"{method}Response", new XElement(Ns + $"{method}Result", new XElement(Ns + "result", result), fields));

    private static int? Authenticate(XElement op, HttpCall call, string method)
    {
        int? profile = LoginCertificate.Authenticate(op, call.Game, out string problem, out _);
        if (profile is null)
            Log.Warning("[atlas] {Method}: {Problem}", method, problem);
        return profile;
    }

    private static XElement CreateSession(XElement op, HttpCall call, bool matchless)
    {
        string method = matchless ? "CreateMatchlessSession" : "CreateSession";
        if (Authenticate(op, call, method) is not { } profile)
            return Result(method, ResultInvalidCertificate);
        var session = new Session
        {
            Csid = Guid.NewGuid().ToString("D"),
            GameId = op.Int("gameid") ?? 0,
            HostProfile = profile,
            Matchless = matchless,
        };
        string ccid = Guid.NewGuid().ToString("D");
        session.Connections[ccid] = (profile, false);
        Sessions[session.Csid] = session;
        Log.Information("[atlas] {Method} game {GameId} platform {Platform}: host profile {Profile} -> csid {Csid} ccid {Ccid}",
            method, session.GameId, op.Text("platformid") ?? "?", profile, session.Csid, ccid);
        return Result(method, ResultSuccess, new XElement(Ns + "csid", session.Csid), new XElement(Ns + "ccid", ccid));
    }

    private static XElement SetReportIntention(XElement op, HttpCall call)
    {
        const string method = "SetReportIntention";
        if (Authenticate(op, call, method) is not { } profile)
            return Result(method, ResultInvalidCertificate);
        string csid = op.Text("csid") ?? "";
        if (!Sessions.TryGetValue(csid, out var session))
        {
            Log.Warning("[atlas] {Method}: unknown csid '{Csid}' from profile {Profile}", method, csid, profile);
            return Result(method, ResultUnknownSession);
        }
        string ccid = op.Text("ccid") is { Length: > 0 } given ? given : Guid.NewGuid().ToString("D");
        bool authoritative = op.Text("authoritative") is "1" or "true";
        session.Connections[ccid] = (profile, authoritative);
        Log.Information("[atlas] {Method} csid {Csid}: profile {Profile} ccid {Ccid} authoritative={Auth}",
            method, csid, profile, ccid, authoritative);
        return Result(method, ResultSuccess, new XElement(Ns + "ccid", ccid));
    }

    private static XElement SubmitReport(XElement op, HttpCall call)
    {
        const string method = "SubmitReport";
        StoreReport(call, op.Text("csid"));
        return Result(method, ResultSuccess);
    }

    private static void StoreReport(HttpCall call, string? csid)
    {
        try
        {
            var dir = System.IO.Path.Combine(GameSpyPlugin.Settings.DataDir, "atlas", "reports");
            Directory.CreateDirectory(dir);
            var file = System.IO.Path.Combine(dir, $"{DateTime.UtcNow:yyyyMMdd-HHmmss-fff}_{csid ?? "binary"}.bin");
            File.WriteAllBytes(file, call.Body);
            Log.Information("[atlas] SubmitReport: {Len} bytes stored as {File}", call.Body.Length, file);
        }
        catch (Exception e)
        {
            Log.Warning(e, "[atlas] SubmitReport: could not store the report");
        }
    }
}
