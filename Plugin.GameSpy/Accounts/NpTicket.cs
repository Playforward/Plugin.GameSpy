using System.Buffers.Binary;
using System.Text;

namespace Plugin.GameSpy.Accounts;

/// <summary>
/// The parts of a PSN (or RPCN) NP ticket that identify the player. A
/// ticket is a 4-byte version, a u32 length, then typed items: u16 type,
/// u16 length, payload. Type 0x3000 is the body section that holds, in
/// order: serial (binary), issuer id (u32), issued and expiry dates (time),
/// user id (u64), online id (32-byte string), region, domain, service id,
/// status... Only the user id and online id are read; the signature is not
/// checked, since nobody here holds Sony's (or RPCN's) key.
/// </summary>
internal sealed record NpTicket(ulong UserId, string OnlineId)
{
    private const ushort TypeU64 = 0x0002;
    private const ushort TypeString = 0x0004;
    private const ushort TypeBody = 0x3000;

    /// <summary>The ticket in a SOAP field: hex or base64 text. Null if it is neither or does not parse.</summary>
    public static NpTicket? FromText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;
        text = text.Trim();
        byte[]? raw = null;
        try { raw = Convert.FromHexString(text); }
        catch (FormatException) { }
        if (raw is null)
        {
            try { raw = Convert.FromBase64String(text); }
            catch (FormatException) { return null; }
        }
        return Parse(raw);
    }

    public static NpTicket? Parse(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < 8)
            return null;
        var body = FindBody(raw[8..]);
        if (body.IsEmpty)
            return null;

        ulong? userId = null;
        string? onlineId = null;
        int p = 0;
        while (p + 4 <= body.Length && (userId is null || onlineId is null))
        {
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(body[p..]);
            ushort len = BinaryPrimitives.ReadUInt16BigEndian(body[(p + 2)..]);
            p += 4;
            if (p + len > body.Length)
                return null;
            var payload = body.Slice(p, len);
            if (type == TypeU64 && len == 8 && userId is null)
                userId = BinaryPrimitives.ReadUInt64BigEndian(payload);
            else if (type == TypeString && onlineId is null && userId is not null)
                onlineId = Encoding.ASCII.GetString(payload).TrimEnd('\0');
            p += len;
        }
        return userId is null || string.IsNullOrEmpty(onlineId) ? null : new NpTicket(userId.Value, onlineId);
    }

    /// <summary>The body section's payload: the first 0x3000 item at the top level.</summary>
    private static ReadOnlySpan<byte> FindBody(ReadOnlySpan<byte> items)
    {
        int p = 0;
        while (p + 4 <= items.Length)
        {
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(items[p..]);
            ushort len = BinaryPrimitives.ReadUInt16BigEndian(items[(p + 2)..]);
            p += 4;
            if (p + len > items.Length)
                return [];
            if (type == TypeBody)
                return items.Slice(p, len);
            p += len;
        }
        return [];
    }
}
