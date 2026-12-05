using Plugin.GameSpy.Http;
using Plugin.GameSpy.Accounts;
using Plugin.GameSpy.Games;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;

namespace Plugin.GameSpy.Auth;

/// <summary>
/// https://&lt;gamename&gt;.auth.pubsvs.gamespy.com/AuthService/AuthService.asmx:
/// LoginProfile and LoginUniqueNick (password login, answered with a signed
/// certificate; they differ only in the lookup), and LoginPs3Cert (PSN
/// ticket login, answered with a partner auth token) and LoginRemoteAuth
/// (that token exchanged for a certificate). The certificate layout and
/// signature follow OpenSpy's webservices AuthService (CryptoWriter.py).
/// </summary>
internal static class AuthService
{
    private static readonly XNamespace Ns = "http://gamespy.net/AuthService/";

    private enum LoginResult
    {
        Success = 0,
        ServerInitFailed = 1,
        UserNotFound = 2,
        InvalidPassword = 3,
        InvalidProfile = 4,
        UniqueNickExpired = 5,
        DbError = 6,
        ServerError = 7,
    }

    public static bool Call(HttpExchange s)
    {
        var call = HttpCall.From(s, "auth");
        call.Capture();

        var op = Soap.Operation(call.Body);
        string method = op?.Name.LocalName ?? call.SoapAction[(call.SoapAction.LastIndexOf('/') + 1)..];
        // Later SDKs (AuthService on <game>.api.gamespy.net) add a "WithGameId"
        // variant of each call, with a <gameid> field and its own result element.
        string baseMethod = method.EndsWith(WithGameId, StringComparison.Ordinal) ? method[..^WithGameId.Length] : method;
        XElement? response = baseMethod switch
        {
            "LoginProfile" when op is not null => Login(op, byUniqueNick: false, call.Game, method),
            "LoginUniqueNick" when op is not null => Login(op, byUniqueNick: true, call.Game, method),
            "LoginPs3Cert" when op is not null => LoginPs3Cert(op, call.Game, method),
            "LoginRemoteAuth" when op is not null => LoginRemoteAuth(op, call.Game, method),
            _ => null,
        };
        if (response is null)
        {
            Log.Warning("[auth] {Method} is not implemented; answering 400", method);
            call.Respond(400, Soap.ContentType, [], "not implemented");
            return true;
        }
        call.Respond(200, Soap.ContentType, Soap.Envelope(response), method);
        return true;
    }

    private const string WithGameId = "WithGameId";

    private static XElement Login(XElement req, bool byUniqueNick, GameSpyGame? game, string method)
    {
        var result = new XElement(Ns + $"{method}Result");
        var code = new XElement(Ns + "responseCode");
        result.Add(code);

        var settings = GameSpyPlugin.Settings.Auth;
        int namespaceId = req.Int("namespaceid") ?? 0;
        int partnerCode = req.Int("partnercode") ?? 0;
        string nick = req.Text("profilenick") ?? "";
        string uniqueNick = req.Text("uniquenick") ?? "";
        string email = req.Text("email") ?? "";
        string? password = DecryptPassword(req.Child("password")?.Text("Value"));
        Log.Information("[auth] {Method} game={Game} nick='{Nick}' uniquenick='{Unique}' namespace={Ns} partner={Partner} password={Pw}",
            method, game?.ToString() ?? "?", nick, uniqueNick, namespaceId, partnerCode,
            password is null ? "UNDECRYPTABLE (game not patched to this server's key?)" : "ok");

        var outcome = Authenticate(byUniqueNick, nick, uniqueNick, email, namespaceId, partnerCode, password, settings, out var profile);
        code.Value = ((int)outcome).ToString();
        if (outcome != LoginResult.Success || profile is null)
        {
            Log.Information("[auth] {Method} -> {Outcome}", method, outcome);
            return result;
        }

        AddCertificate(result, profile, game);
        Log.Information("[auth] {Method} -> profile {ProfileId} '{Nick}'", method, profile.ProfileId, profile.Nick);
        return result;
    }

    /// <summary>peerkeyprivate and a signed certificate for <paramref name="profile"/>.</summary>
    private static void AddCertificate(XElement result, Profile profile, GameSpyGame? game)
    {
        var settings = GameSpyPlugin.Settings.Auth;
        var keys = GameSpyPlugin.Keys;
        result.Add(new XElement(Ns + "peerkeyprivate", keys.PeerPrivateHex));
        string byteOrder = game?.SignatureIntegerByteOrder ?? settings.SignatureIntegerByteOrder;
        result.Add(Certificate(profile, TimeSpan.FromHours(settings.CertificateLifetimeHours), byteOrder, keys));
    }

    /// <summary>
    /// The second half of PS3 login: the authtoken and challenge LoginPs3Cert
    /// handed out, exchanged for the same certificate a password login gets.
    /// A challenge that differs from the one issued is logged, not refused,
    /// until a capture shows what the SDK puts there.
    /// </summary>
    private static XElement LoginRemoteAuth(XElement req, GameSpyGame? game, string method)
    {
        var result = new XElement(Ns + $"{method}Result");
        var code = new XElement(Ns + "responseCode");
        result.Add(code);

        string token = req.Text("authtoken") ?? "";
        string challenge = req.Text("challenge") ?? "";
        var issued = GameSpyPlugin.Profiles.RedeemAuthToken(token);
        var profile = issued is null ? null : GameSpyPlugin.Profiles.ById(issued.Value.ProfileId);
        if (profile is null)
        {
            Log.Warning("[auth] {Method} game={Game}: auth token unknown or expired", method, game?.ToString() ?? "?");
            code.Value = ((int)LoginResult.InvalidProfile).ToString();
            return result;
        }
        if (!string.Equals(challenge, issued!.Value.Challenge, StringComparison.OrdinalIgnoreCase))
            Log.Warning("[auth] {Method}: challenge '{Got}' is not the one issued ('{Issued}'); accepting the token anyway",
                method, challenge, issued.Value.Challenge);

        code.Value = ((int)LoginResult.Success).ToString();
        AddCertificate(result, profile, game);
        Log.Information("[auth] {Method} game={Game} -> profile {ProfileId} '{Nick}'",
            method, game?.ToString() ?? "?", profile.ProfileId, profile.Nick);
        return result;
    }

    /// <summary>
    /// The player is whoever the NP ticket names (PSN, or RPCN under RPCS3);
    /// the ticket's signature cannot be checked. The reply is an auth token
    /// and challenge the client then presents to GP. OpenSpy answers every
    /// PS3 with one stub account; here each PSN account gets its own profile.
    /// </summary>
    private static XElement LoginPs3Cert(XElement req, GameSpyGame? game, string method)
    {
        var result = new XElement(Ns + $"{method}Result");
        var code = new XElement(Ns + "responseCode");
        result.Add(code);

        int namespaceId = req.Int("namespaceid") ?? 0;
        int partnerCode = req.Int("partnercode") ?? 0;
        string? ticketText = req.Child("npticket")?.Text("Value") ?? req.Text("npticket");
        var ticket = NpTicket.FromText(ticketText);
        if (ticket is null)
        {
            Log.Warning("[auth] {Method} game={Game}: NP ticket missing or unreadable ({Len} characters); see the capture",
                method, game?.ToString() ?? "?", ticketText?.Length ?? 0);
            code.Value = ((int)LoginResult.InvalidProfile).ToString();
            return result;
        }

        var profile = GameSpyPlugin.Profiles.ForPsnAccount(ticket.UserId, ticket.OnlineId, namespaceId, partnerCode);
        var (token, challenge) = GameSpyPlugin.Profiles.IssueAuthToken(profile.ProfileId,
            TimeSpan.FromHours(GameSpyPlugin.Settings.Auth.CertificateLifetimeHours));
        code.Value = ((int)LoginResult.Success).ToString();
        result.Add(new XElement(Ns + "authToken", token));
        result.Add(new XElement(Ns + "partnerChallenge", challenge));
        Log.Information("[auth] {Method} game={Game} psn='{OnlineId}' namespace={Ns} partner={Partner} -> profile {ProfileId}",
            method, game?.ToString() ?? "?", ticket.OnlineId, namespaceId, partnerCode, profile.ProfileId);
        return result;
    }

    private static LoginResult Authenticate(bool byUniqueNick, string nick, string uniqueNick, string email,
        int namespaceId, int partnerCode, string? password, AuthSettings settings, out Profile? profile)
    {
        profile = byUniqueNick
            ? GameSpyPlugin.Profiles.ByUniqueNick(uniqueNick, namespaceId)
            : GameSpyPlugin.Profiles.ByNick(nick, email, namespaceId);
        if (password is null)
            return LoginResult.InvalidPassword;
        if (profile is null)
        {
            if (!settings.OpenLogin)
                return LoginResult.UserNotFound;
            if ((byUniqueNick ? uniqueNick : nick).Length == 0)
                return LoginResult.InvalidProfile;
            profile = GameSpyPlugin.Profiles.Create(byUniqueNick ? uniqueNick : nick, uniqueNick, email,
                namespaceId, partnerCode, password);
            return LoginResult.Success;
        }
        return ProfileStore.PasswordMatches(profile, password) ? LoginResult.Success : LoginResult.InvalidPassword;
    }

    /// <summary>The client encrypts its password to the signing key, PKCS#1 v1.5, hex.</summary>
    private static string? DecryptPassword(string? hex)
    {
        if (string.IsNullOrEmpty(hex))
            return null;
        try
        {
            byte[] plain = GameSpyPlugin.Keys.Signing.Decrypt(Convert.FromHexString(hex), RSAEncryptionPadding.Pkcs1);
            return Encoding.UTF8.GetString(plain);
        }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            return null;
        }
    }

    private static XElement Certificate(Profile p, TimeSpan lifetime, string byteOrder, AuthKeys keys)
    {
        var issued = DateTimeOffset.UtcNow;
        uint expire = (uint)issued.Add(lifetime).ToUnixTimeSeconds();
        const string cdKeyHash = "D41D8CD98F00B204E9800998ECF8427E"; // MD5 of "": consoles have no CD key
        byte[] serverData = RandomNumberGenerator.GetBytes(128);

        var cert = new LoginCertificate
        {
            Length = 0,
            Version = 1,
            PartnerCode = (uint)p.PartnerCode,
            NamespaceId = (uint)p.NamespaceId,
            UserId = (uint)p.UserId,
            ProfileId = (uint)p.ProfileId,
            ExpireTime = expire,
            ProfileNick = p.Nick,
            UniqueNick = p.UniqueNick,
            CdKeyHash = cdKeyHash,
            PeerModulusHex = keys.PeerModulusHex,
            PeerExponentHex = keys.PeerExponentHex,
            ServerData = serverData,
        };
        bool big = string.Equals(byteOrder, "big", StringComparison.OrdinalIgnoreCase);
        byte[] signature = keys.Signing.SignData(cert.SignedBytes(big), HashAlgorithmName.MD5, RSASignaturePadding.Pkcs1);

        return new XElement(Ns + "certificate",
            new XElement(Ns + "length", 0),
            new XElement(Ns + "version", 1),
            new XElement(Ns + "partnercode", p.PartnerCode),
            new XElement(Ns + "namespaceid", p.NamespaceId),
            new XElement(Ns + "userid", p.UserId),
            new XElement(Ns + "profileid", p.ProfileId),
            new XElement(Ns + "expiretime", expire),
            new XElement(Ns + "profilenick", p.Nick),
            new XElement(Ns + "uniquenick", p.UniqueNick),
            new XElement(Ns + "cdkeyhash", cdKeyHash),
            new XElement(Ns + "peerkeymodulus", keys.PeerModulusHex),
            new XElement(Ns + "peerkeyexponent", keys.PeerExponentHex),
            new XElement(Ns + "serverdata", Convert.ToHexString(serverData)),
            new XElement(Ns + "signature", Convert.ToHexString(signature)),
            // Later SDKs (Gotham City Impostors PS3) fail the whole certificate when this is missing:
            // a string of up to 64 characters, outside the signature, stored and sent back with the
            // certificate to other services. GameSpy's own format is unknown; the issue time is used.
            // Older SDKs ignore the extra element.
            new XElement(Ns + "timestamp", issued.ToUnixTimeSeconds()));
    }
}
