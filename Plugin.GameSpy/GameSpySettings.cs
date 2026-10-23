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
