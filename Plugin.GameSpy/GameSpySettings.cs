namespace Plugin.GameSpy;

/// <summary>
/// Read from Configs/GameSpyConfig.json. These are plugin-wide defaults;
/// which games are served, and per-game overrides, come from each title's
/// gamespy/game.json (see <see cref="Games.GameSpyGame"/>).
/// </summary>
public sealed class GameSpySettings
{
    /// <summary>
    /// Every request is written here (request line, headers, raw body) so the
    /// protocol can be worked out offline. Empty disables it.
    /// </summary>
    public string CaptureDir { get; set; } = "Captures/gamespy";

    /// <summary>
    /// Where accounts and Sake tables are kept between runs.
    /// </summary>
    public string DataDir { get; set; } = "Data/gamespy";

    /// <summary>
    /// Status sent for a title web page with no response file yet.
    /// 404 keeps the client on its own failure path instead of feeding it a
    /// guessed body.
    /// </summary>
    public int MissingResponseStatus { get; set; } = 404;

    /// <summary>
    /// UDP port of the QR2 / availability service (GameSpy's 27900). It also
    /// needs a UDP listener on that port in ServerAppSettings.json.
    /// </summary>
    public int QrPort { get; set; } = 27900;

    /// <summary>
    /// Answer the availability check ("is GameSpy up?") for a game name no
    /// game.json lists, instead of staying silent. A bring-up aid for a new
    /// game whose GameSpy name is not known yet: the game gets past the check
    /// and the name is logged so it can go into GameNames. Leave it off
    /// otherwise; it makes every GameSpy game look served.
    /// </summary>
    public bool AnswerUnknownAvailabilityChecks { get; set; } = false;

    /// <summary>
    /// Ports (TCP or UDP, matched against the listener the bytes arrived on)
    /// whose raw traffic is logged and written to &lt;CaptureDir&gt;/raw: what a
    /// game sends to services this plugin does not implement yet, such as the
    /// server browser (28910), NAT negotiation (27901) or a TLS port. HTTP
    /// requests are not raw traffic and are captured by their routes instead.
    /// </summary>
    public List<int> RawCapturePorts { get; set; } = [];

    /// <summary>Bytes written per connection (TCP) or per peer (UDP) before the raw capture of it stops.</summary>
    public int RawCaptureMaxBytes { get; set; } = 1 << 20;

    /// <summary>UDP port of NAT negotiation (natneg1/2/3.gamespy.com, 27901). Needs a UDP listener on it. 0 disables it.</summary>
    public int NatNegPort { get; set; } = 27901;

    /// <summary>
    /// TCP listener ports of the SB v2 server browser (28910). Each needs a TCP listener in
    /// ServerAppSettings.json. Lists are encrypted with the game's SecretKey (game.json).
    /// </summary>
    public List<int> ServerBrowserPorts { get; set; } = [28910];

    /// <summary>
    /// TCP ports on which this plugin ends SSL 3.0 itself and serves the
    /// GameSpy web services inside (GameSpy's SDK always uses 443 for https).
    /// ServerApp's own TLS cannot speak SSL 3.0 with RC4, which is all the SDK
    /// offers. Each needs a TCP listener with UseCerts off in ServerAppSettings.json.
    /// </summary>
    public List<int> HttpsPorts { get; set; } = [443];

    /// <summary>PKCS#1 PEM of the SSL server key; created on first start.</summary>
    public string HttpsKeyFile { get; set; } = "Configs/GameSpySsl.pem";

    /// <summary>Size of a newly created SSL server key. GameSpy's hosts used 1024.</summary>
    public int HttpsKeyBits { get; set; } = 1024;

    public AuthSettings Auth { get; set; } = new();

    public SakeSettings Sake { get; set; } = new();
}

public sealed class AuthSettings
{
    /// <summary>
    /// PKCS#1 PEM of the key that signs login certificates and decrypts the
    /// client's password. Created on first start. The game checks both against
    /// the RSA modulus compiled into it (GameSpy's, a 256-hex-digit string
    /// next to "010001" in the executable), so it has to be patched to this key's
    /// modulus, which is logged at start and written beside the key as .modulus.txt.
    /// </summary>
    public string SigningKeyFile { get; set; } = "Configs/GameSpyAuthSigning.pem";

    /// <summary>
    /// PKCS#1 PEM of the peer key handed to every client in its certificate
    /// (peerkeymodulus/peerkeyexponent, private half in peerkeyprivate).
    /// Clients use it to authenticate each other. Created on first start.
    /// </summary>
    public string PeerKeyFile { get; set; } = "Configs/GameSpyAuthPeer.pem";

    /// <summary>
    /// Create the account on first login instead of answering "user not found".
    /// The password given then is remembered and required afterwards.
    /// </summary>
    public bool OpenLogin { get; set; } = true;

    /// <summary>How long a certificate (expiretime) and its login ticket stay valid.</summary>
    public int CertificateLifetimeHours { get; set; } = 24;

    /// <summary>
    /// Byte order of the integer fields hashed for the certificate signature.
    /// OpenSpy uses little-endian because its PC clients compute the hash on
    /// x86. A big-endian console client may hash them in its own order; this
    /// is unconfirmed for big-endian consoles (Xbox 360, PS3), so a game can
    /// set "big" in its game.json if it rejects certificates signed with the
    /// key it was patched to.
    /// </summary>
    public string SignatureIntegerByteOrder { get; set; } = "little";
}

public sealed class SakeSettings
{
    /// <summary>
    /// Answer a loginTicket that no login on this server issued by creating a
    /// placeholder owner for it, instead of "LoginTicketInvalid". A bring-up
    /// aid for a game whose ticket source is not served yet; set it per game
    /// in game.json rather than here.
    /// </summary>
    public bool AcceptUnknownLoginTickets { get; set; } = false;

    /// <summary>The limitPerOwner GetRecordLimit reports. CreateRecord refuses beyond it.</summary>
    public int RecordLimitPerOwner { get; set; } = 5000;

    /// <summary>Upper bound on rows returned by one search, whatever "max" asks for.</summary>
    public int MaxRowsPerSearch { get; set; } = 1000;
}
