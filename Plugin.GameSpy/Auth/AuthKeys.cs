using System.Security.Cryptography;

namespace Plugin.GameSpy.Auth;

/// <summary>
/// The two RSA keys AuthService needs. Neither is GameSpy's: its signing key
/// was never public, so this server signs with its own and the game is
/// patched to trust it (see docs/PROTOCOL.md, "Client patch").
/// </summary>
internal sealed class AuthKeys
{
    public required RSA Signing { get; init; }
    public required RSA Peer { get; init; }

    /// <summary>Peer key parts as the certificate carries them: even-length uppercase hex.</summary>
    public required string PeerModulusHex { get; init; }
    public required string PeerExponentHex { get; init; }
    public required string PeerPrivateHex { get; init; }

    public static AuthKeys LoadOrCreate(AuthSettings settings)
    {
        var signing = LoadOrCreate(settings.SigningKeyFile, "signing");
        var peer = LoadOrCreate(settings.PeerKeyFile, "peer");

        string modulus = Convert.ToHexString(signing.ExportParameters(false).Modulus!);
        File.WriteAllText(Path.ChangeExtension(settings.SigningKeyFile, ".modulus.txt"), modulus + "\n");
        Log.Information("[auth] signing key modulus (patch over GameSpy's in the game; 256 hex digits): {Modulus}", modulus);

        var p = peer.ExportParameters(true);
        return new AuthKeys
        {
            Signing = signing,
            Peer = peer,
            PeerModulusHex = Convert.ToHexString(p.Modulus!),
            PeerExponentHex = Convert.ToHexString(p.Exponent!),
            PeerPrivateHex = Convert.ToHexString(p.D!),
        };
    }

    /// <summary>
    /// 1024 bits, because the game's buffer for the modulus is GameSpy's
    /// 128-byte key and the patch has to fit in place.
    /// </summary>
    private static RSA LoadOrCreate(string path, string what)
    {
        var rsa = RSA.Create();
        if (File.Exists(path))
        {
            rsa.ImportFromPem(File.ReadAllText(path));
            if (rsa.KeySize != 1024)
                throw new InvalidOperationException($"{path}: the {what} key is {rsa.KeySize} bits; GameSpy clients need 1024");
            return rsa;
        }
        rsa.KeySize = 1024;
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
        File.WriteAllText(path, rsa.ExportRSAPrivateKeyPem());
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Log.Warning("[auth] created a new {What} key at {Path}; a game patched for an older key will reject logins", what, path);
        return rsa;
    }
}
