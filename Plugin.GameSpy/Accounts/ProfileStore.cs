using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Plugin.GameSpy.Accounts;

/// <summary>
/// A GameSpy account and its single profile. GameSpy separates the two
/// (userid per email, profileid per nick), but the console titles create one
/// of each, so they are kept together.
/// </summary>
public sealed class Profile
{
    public int UserId { get; set; }
    public int ProfileId { get; set; }
    public string Email { get; set; } = "";
    public string Nick { get; set; } = "";
    public string UniqueNick { get; set; } = "";
    public int NamespaceId { get; set; }
    public int PartnerCode { get; set; }

    /// <summary>
    /// SHA-256 of the password the first login gave, hex. Empty for a
    /// profile with no password (PSN-linked or placeholder), which no
    /// password login can open.
    /// </summary>
    public string PasswordSha256 { get; set; } = "";

    /// <summary>PSN/RPCN account id for a profile created by LoginPs3Cert; 0 otherwise.</summary>
    public ulong PsnUserId { get; set; }

    public DateTime Created { get; set; }
}

/// <summary>
/// Profiles on disk (one JSON file); login tickets and auth tokens in memory.
/// A login ticket is what Sake requests carry to say who is asking; an auth
/// token is what LoginPs3Cert hands out for the client's GP login. Both die
/// with the process, after which the client logs in again.
/// </summary>
internal sealed class ProfileStore
{
    private const int FirstUserId = 10_000_001;
    private const int FirstProfileId = 20_000_001;

    private readonly string _path;
    private readonly object _lock = new();
    private readonly List<Profile> _profiles;
    private readonly ConcurrentDictionary<string, (int ProfileId, DateTime Expires)> _tickets = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, (int ProfileId, string Challenge, DateTime Expires)> _authTokens = new(StringComparer.Ordinal);

    public ProfileStore(string path)
    {
        _path = path;
        _profiles = File.Exists(path)
            ? JsonSerializer.Deserialize<List<Profile>>(File.ReadAllText(path)) ?? []
            : [];
        Log.Information("[gamespy] {Count} profile(s) loaded from {Path}", _profiles.Count, path);
    }

    public Profile? ById(int profileId)
    {
        lock (_lock)
            return _profiles.FirstOrDefault(p => p.ProfileId == profileId);
    }

    /// <summary>LoginProfile's lookup: nick and email within a namespace.</summary>
    public Profile? ByNick(string nick, string email, int namespaceId)
    {
        lock (_lock)
            return _profiles.FirstOrDefault(p => p.NamespaceId == namespaceId
                && string.Equals(p.Nick, nick, StringComparison.Ordinal)
                && string.Equals(p.Email, email, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>LoginUniqueNick's lookup.</summary>
    public Profile? ByUniqueNick(string uniqueNick, int namespaceId)
    {
        lock (_lock)
            return _profiles.FirstOrDefault(p => p.NamespaceId == namespaceId
                && string.Equals(p.UniqueNick, uniqueNick, StringComparison.OrdinalIgnoreCase));
    }

    public Profile Create(string nick, string uniqueNick, string email, int namespaceId, int partnerCode, string? password)
    {
        lock (_lock)
        {
            var p = new Profile
            {
                UserId = _profiles.Count == 0 ? FirstUserId : _profiles.Max(x => x.UserId) + 1,
                ProfileId = _profiles.Count == 0 ? FirstProfileId : _profiles.Max(x => x.ProfileId) + 1,
                Email = email,
                Nick = nick,
                UniqueNick = uniqueNick,
                NamespaceId = namespaceId,
                PartnerCode = partnerCode,
                PasswordSha256 = password is null ? "" : Hash(password),
                Created = DateTime.UtcNow,
            };
            _profiles.Add(p);
            SaveLocked();
            Log.Information("[gamespy] created profile {ProfileId} '{Nick}' (namespace {Ns})", p.ProfileId, nick, namespaceId);
            return p;
        }
    }

    public static bool PasswordMatches(Profile p, string password) =>
        p.PasswordSha256.Length != 0 && CryptographicOperations.FixedTimeEquals(
            Convert.FromHexString(p.PasswordSha256), SHA256.HashData(Encoding.UTF8.GetBytes(password)));

    /// <summary>
    /// The profile linked to a PSN account in a namespace, created on first
    /// sight with the online id as nick.
    /// </summary>
    public Profile ForPsnAccount(ulong psnUserId, string onlineId, int namespaceId, int partnerCode)
    {
        lock (_lock)
        {
            var p = _profiles.FirstOrDefault(x => x.PsnUserId == psnUserId && x.NamespaceId == namespaceId);
            if (p is not null)
                return p;
            p = Create(onlineId, onlineId, "", namespaceId, partnerCode, null);
            p.PsnUserId = psnUserId;
            SaveLocked();
            return p;
        }
    }

    /// <summary>
    /// A partner auth token and its challenge, as LoginPs3Cert returns them.
    /// The client presents the token to GP (\authtoken\) with a response
    /// computed from the challenge.
    /// </summary>
    public (string Token, string Challenge) IssueAuthToken(int profileId, TimeSpan lifetime)
    {
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        string challenge = Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
        _authTokens[token] = (profileId, challenge, DateTime.UtcNow + lifetime);
        return (token, challenge);
    }

    /// <summary>The profile and challenge an auth token was issued with, or null when unknown or expired.</summary>
    public (int ProfileId, string Challenge)? RedeemAuthToken(string token)
    {
        if (!_authTokens.TryGetValue(token, out var t) || t.Expires < DateTime.UtcNow)
            return null;
        return (t.ProfileId, t.Challenge);
    }

    public string IssueTicket(int profileId, TimeSpan lifetime)
    {
        string ticket = Convert.ToBase64String(RandomNumberGenerator.GetBytes(18)).Replace('+', '_').Replace('/', '-');
        _tickets[ticket] = (profileId, DateTime.UtcNow + lifetime);
        return ticket;
    }

    /// <summary>The profile a ticket was issued to, or null when unknown or expired.</summary>
    public int? Redeem(string ticket)
    {
        if (!_tickets.TryGetValue(ticket, out var t))
            return null;
        if (t.Expires < DateTime.UtcNow)
        {
            _tickets.TryRemove(ticket, out _);
            return null;
        }
        return t.ProfileId;
    }

    /// <summary>
    /// Binds a ticket nobody issued to a new placeholder profile, for
    /// <see cref="SakeSettings.AcceptUnknownLoginTickets"/>. The same ticket
    /// keeps the same owner until the server restarts.
    /// </summary>
    public int AdoptTicket(string ticket, TimeSpan lifetime)
    {
        lock (_lock)
        {
            if (Redeem(ticket) is int known)
                return known;
            var p = Create($"ticket-{_profiles.Count + 1}", "", "", 0, 0, null);
            _tickets[ticket] = (p.ProfileId, DateTime.UtcNow + lifetime);
            Log.Warning("[gamespy] unknown login ticket adopted as placeholder profile {ProfileId}", p.ProfileId);
            return p.ProfileId;
        }
    }

    public void Save()
    {
        lock (_lock)
            SaveLocked();
    }

    private void SaveLocked()
    {
        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_profiles, JsonOptions));
        File.Move(tmp, _path, overwrite: true);
    }

    private static string Hash(string password) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(password)));

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
}
