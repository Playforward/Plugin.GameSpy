using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Plugin.GameSpy.Games;

namespace Plugin.GameSpy.Auth;

/// <summary>
/// The login certificate AuthService signs (GSLoginCertificate in the SDK), and
/// the "certificate + proof" credentials later SDKs send to the other services
/// (Sake's /Public path) in place of a login ticket.
///
/// Signed bytes, from wsLoginCertIsValid (GCI PS3 1.06, 0x67b09c), in order:
/// - the seven u32 fields, in <c>SignatureIntegerByteOrder</c>;
/// - profilenick, uniquenick and cdkeyhash as ASCII, without NUL;
/// - the peer modulus and exponent as minimal big-endian bytes;
/// - serverdata (128 bytes).
///
/// The signature is RSA PKCS#1 v1.5 over MD5. Any <c>timestamp</c> is not
/// signed. The proof is MD5 of the peer private exponent (the
/// <c>peerkeyprivate</c> handed out with the certificate) as minimal big-endian
/// bytes: the SDK's GSLoginPrivateData key hash.
/// </summary>
internal sealed class LoginCertificate
{
    public uint Length { get; init; }
    public uint Version { get; init; } = 1;
    public uint PartnerCode { get; init; }
    public uint NamespaceId { get; init; }
    public uint UserId { get; init; }
    public uint ProfileId { get; init; }
    public uint ExpireTime { get; init; }
    public string ProfileNick { get; init; } = "";
    public string UniqueNick { get; init; } = "";
    public string CdKeyHash { get; init; } = "";
    public string PeerModulusHex { get; init; } = "";
    public string PeerExponentHex { get; init; } = "";
    public byte[] ServerData { get; init; } = [];
    public byte[] Signature { get; init; } = [];

    public byte[] SignedBytes(bool bigEndianIntegers)
    {
        using var signed = new MemoryStream();
        Span<byte> b = stackalloc byte[4];
        foreach (uint v in new[] { Length, Version, PartnerCode, NamespaceId, UserId, ProfileId, ExpireTime })
        {
            if (bigEndianIntegers) BinaryPrimitives.WriteUInt32BigEndian(b, v);
            else BinaryPrimitives.WriteUInt32LittleEndian(b, v);
            signed.Write(b);
        }
        signed.Write(Encoding.ASCII.GetBytes(ProfileNick));
        signed.Write(Encoding.ASCII.GetBytes(UniqueNick));
        signed.Write(Encoding.ASCII.GetBytes(CdKeyHash));
        signed.Write(MinimalBigEndian(PeerModulusHex));
        signed.Write(MinimalBigEndian(PeerExponentHex));
        signed.Write(ServerData);
        return signed.ToArray();
    }

    /// <summary>A big integer as the SDK hashes it (gsLargeIntAddToMD5): big-endian, leading zero bytes dropped.</summary>
    public static byte[] MinimalBigEndian(string hex)
    {
        byte[] bytes = Convert.FromHexString(hex.Length % 2 == 1 ? "0" + hex : hex);
        int start = 0;
        while (start < bytes.Length - 1 && bytes[start] == 0)
            start++;
        return bytes[start..];
    }

    /// <summary>The proof a client holding <paramref name="peerPrivateHex"/> sends: MD5 of it, lowercase hex.</summary>
    public static string Proof(string peerPrivateHex) =>
        Convert.ToHexStringLower(MD5.HashData(MinimalBigEndian(peerPrivateHex)));

    /// <summary>Reads a &lt;certificate&gt; element as the client echoes it back; null if a field is missing or malformed.</summary>
    public static LoginCertificate? FromXml(XElement cert)
    {
        try
        {
            uint U(string name) => uint.Parse(cert.Text(name) ?? throw new FormatException(name), CultureInfo.InvariantCulture);
            string S(string name) => cert.Text(name) ?? throw new FormatException(name);
            return new LoginCertificate
            {
                Length = U("length"),
                Version = U("version"),
                PartnerCode = U("partnercode"),
                NamespaceId = U("namespaceid"),
                UserId = U("userid"),
                ProfileId = U("profileid"),
                ExpireTime = U("expiretime"),
                ProfileNick = S("profilenick"),
                UniqueNick = S("uniquenick"),
                CdKeyHash = S("cdkeyhash"),
                PeerModulusHex = S("peerkeymodulus"),
                PeerExponentHex = S("peerkeyexponent"),
                ServerData = Convert.FromHexString(S("serverdata")),
                Signature = Convert.FromHexString(S("signature")),
            };
        }
        catch (FormatException)
        {
            return null;
        }
        catch (OverflowException)
        {
            return null;
        }
    }

    /// <summary>
    /// The profile a request's &lt;certificate&gt; and &lt;proof&gt; prove, or null with
    /// <paramref name="problem"/> saying why not (logged by the caller).
    /// </summary>
    public static int? Authenticate(XElement request, GameSpyGame? game, out string problem, out bool expired)
    {
        expired = false;
        problem = "";
        if (request.Child("certificate") is not { } element || FromXml(element) is not { } cert)
        {
            problem = "certificate missing, or a field is missing or malformed";
            return null;
        }
        string byteOrder = game?.SignatureIntegerByteOrder ?? GameSpyPlugin.Settings.Auth.SignatureIntegerByteOrder;
        bool big = string.Equals(byteOrder, "big", StringComparison.OrdinalIgnoreCase);
        if (cert.Problem(request.Text("proof") ?? "", big, GameSpyPlugin.Keys) is { } p)
        {
            problem = $"certificate for profile {cert.ProfileId} refused: {p}";
            expired = p.StartsWith("expired", StringComparison.Ordinal);
            return null;
        }
        if (GameSpyPlugin.Profiles.ById((int)cert.ProfileId) is null)
        {
            problem = $"certificate names profile {cert.ProfileId}, which this server does not have";
            return null;
        }
        return (int)cert.ProfileId;
    }

    /// <summary>
    /// Why a certificate and proof a client sent are not acceptable, or null when they are:
    /// signed by this server's key, not expired, and the proof matches the peer key issued with it.
    /// </summary>
    public string? Problem(string proof, bool bigEndianIntegers, AuthKeys keys)
    {
        if (!keys.Signing.VerifyData(SignedBytes(bigEndianIntegers), Signature, HashAlgorithmName.MD5, RSASignaturePadding.Pkcs1))
            return "signature does not verify (issued under another signing key, or another SignatureIntegerByteOrder?)";
        if (DateTimeOffset.FromUnixTimeSeconds(ExpireTime) < DateTimeOffset.UtcNow)
            return $"expired at {DateTimeOffset.FromUnixTimeSeconds(ExpireTime):u}";
        if (!string.Equals(PeerModulusHex, keys.PeerModulusHex, StringComparison.OrdinalIgnoreCase))
            return "peer key is not this server's";
        if (!string.Equals(proof, Proof(keys.PeerPrivateHex), StringComparison.OrdinalIgnoreCase))
            return "proof does not match the peer key";
        return null;
    }
}
