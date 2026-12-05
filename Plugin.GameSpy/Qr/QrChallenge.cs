using System.Security.Cryptography;
using System.Text;

namespace Plugin.GameSpy.Qr;

/// <summary>
/// The QR2 registration challenge. The master sends a string; the server answers
/// gs_encode(gs_encrypt(secretKey, challenge)), the GameSpy SDK's qr2
/// compute_challenge_response, so a correct answer proves the game knows the secret key.
/// </summary>
internal static class QrChallenge
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    /// <summary>
    /// A new challenge. As OpenSpy's master builds it: six random characters, "00", then the server's
    /// public IP (8 hex digits) and port (4 hex digits) as the master sees them.
    /// </summary>
    public static string New(System.Net.IPEndPoint server)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < 6; i++)
            sb.Append(Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)]);
        byte[] ip = server.Address.MapToIPv4().GetAddressBytes();
        sb.Append("00").Append(Convert.ToHexString(ip)).Append(server.Port.ToString("X4"));
        return sb.ToString();
    }

    /// <summary>The response a game holding <paramref name="secretKey"/> sends for <paramref name="challenge"/>.</summary>
    public static string Response(string challenge, string secretKey)
    {
        byte[] buffer = Encoding.ASCII.GetBytes(challenge);
        Encrypt(Encoding.ASCII.GetBytes(secretKey), buffer);
        return Encode(buffer);
    }

    /// <summary>gs_encrypt: RC4 key schedule, but the stream index also advances by each plaintext byte + 1.</summary>
    private static void Encrypt(byte[] key, byte[] buffer)
    {
        var state = new byte[256];
        for (int i = 0; i < 256; i++)
            state[i] = (byte)i;
        byte x = 0, y = 0;
        for (int i = 0; i < 256; i++)
        {
            y = (byte)(key[x] + state[i] + y);
            x = (byte)((x + 1) % key.Length);
            (state[i], state[y]) = (state[y], state[i]);
        }
        x = 0;
        y = 0;
        for (int i = 0; i < buffer.Length; i++)
        {
            x = (byte)(x + buffer[i] + 1);
            y = (byte)(state[x] + y);
            (state[x], state[y]) = (state[y], state[x]);
            buffer[i] ^= state[(byte)(state[x] + state[y])];
        }
    }

    /// <summary>gs_encode: base64's alphabet, no '=' padding (a short final group is padded with zero bytes).</summary>
    private static string Encode(byte[] data)
    {
        const string b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        var sb = new StringBuilder();
        for (int i = 0; i < data.Length; i += 3)
        {
            int a = data[i], b = i + 1 < data.Length ? data[i + 1] : 0, c = i + 2 < data.Length ? data[i + 2] : 0;
            sb.Append(b64[a >> 2]).Append(b64[((a & 3) << 4) | (b >> 4)])
              .Append(b64[((b & 15) << 2) | (c >> 6)]).Append(b64[c & 63]);
        }
        return sb.ToString();
    }
}
