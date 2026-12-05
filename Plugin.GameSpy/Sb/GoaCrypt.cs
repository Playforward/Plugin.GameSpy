namespace Plugin.GameSpy.Sb;

/// <summary>
/// The server browser's stream cipher (the GameSpy SDK's sb_crypt "GOACrypt", aluigi's enctypex).
/// The master answers a list request with a short clear header carrying a random salt; both sides
/// then key the cipher from the client's 8-byte challenge mixed with the game's secret key and the
/// salt. Everything after the header is encrypted. The cipher state runs on for the rest of the
/// connection.
/// </summary>
internal sealed class GoaCrypt
{
    private readonly byte[] _cards = new byte[256];
    private byte _rotor, _ratchet, _avalanche, _lastPlain, _lastCipher;

    /// <summary>The SDK's InitCryptKey: mixes the client challenge with the secret key and salt, then keys the cipher.</summary>
    public static GoaCrypt ForList(ReadOnlySpan<byte> clientChallenge, string secretKey, ReadOnlySpan<byte> salt)
    {
        byte[] key = clientChallenge[..8].ToArray();
        var secret = System.Text.Encoding.ASCII.GetBytes(secretKey);
        for (int i = 0; i < salt.Length; i++)
            key[(secret[i % secret.Length] * i) & 7] ^= (byte)(key[i & 7] ^ salt[i]);
        return new GoaCrypt(key);
    }

    public GoaCrypt(ReadOnlySpan<byte> key)
    {
        for (int i = 0; i < 256; i++)
            _cards[i] = (byte)i;
        byte rsum = 0;
        int keyPos = 0;
        for (int i = 255; i >= 0; i--)
        {
            byte swap = KeyRand(i, key, ref rsum, ref keyPos);
            (_cards[i], _cards[swap]) = (_cards[swap], _cards[i]);
        }
        _rotor = _cards[1];
        _ratchet = _cards[3];
        _avalanche = _cards[5];
        _lastPlain = _cards[7];
        _lastCipher = _cards[rsum];
    }

    private byte KeyRand(int limit, ReadOnlySpan<byte> key, ref byte rsum, ref int keyPos)
    {
        if (limit == 0)
            return 0;
        int mask = 1;
        while (mask < limit)
            mask = (mask << 1) + 1;
        int retries = 0, u;
        do
        {
            rsum = (byte)(_cards[rsum] + key[keyPos++]);
            if (keyPos >= key.Length)
            {
                keyPos = 0;
                rsum = (byte)(rsum + key.Length);
            }
            u = mask & rsum;
            if (++retries > 11)
                u %= limit;
        } while (u > limit);
        return (byte)u;
    }

    public void Encrypt(Span<byte> data)
    {
        for (int i = 0; i < data.Length; i++)
        {
            byte b = data[i];
            _ratchet = (byte)(_ratchet + _cards[_rotor++]);
            byte swap = _cards[_lastCipher];
            _cards[_lastCipher] = _cards[_ratchet];
            _cards[_ratchet] = _cards[_lastPlain];
            _cards[_lastPlain] = _cards[_rotor];
            _cards[_rotor] = swap;
            _avalanche = (byte)(_avalanche + _cards[swap]);
            _lastCipher = (byte)(b
                ^ _cards[(byte)(_cards[_avalanche] + _cards[_rotor])]
                ^ _cards[_cards[(byte)(_cards[_lastPlain] + _cards[_lastCipher] + _cards[_ratchet])]]);
            _lastPlain = b;
            data[i] = _lastCipher;
        }
    }
}
