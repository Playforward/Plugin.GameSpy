using ServerShared.Controllers;
using ServerShared.EventArguments;
using ServerShared.Server;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Text;

namespace Plugin.GameSpy.Capture;

/// <summary>
/// Records what clients send on <see cref="GameSpySettings.RawCapturePorts"/>:
/// non-HTTP TCP streams (ServerApp hands those to plugins as raw bytes) and UDP
/// datagrams. Nothing is answered. Each TCP connection and each UDP peer gets
/// one file under &lt;CaptureDir&gt;/raw holding its bytes in arrival order
/// (UDP datagrams as u16 big-endian length + payload), and the log shows the
/// start of each, with a TLS/SSL ClientHello decoded (record and client
/// version, cipher suites) so a new game's TLS needs are visible at once.
/// </summary>
internal sealed class RawCapture
{
    private const int PreviewBytes = 96;

    private readonly HashSet<int> _ports;
    private readonly string? _dir;
    private readonly int _maxBytes;
    private readonly ConcurrentDictionary<string, Stream> _open = new();
    private readonly ConcurrentDictionary<string, long> _written = new();
    private readonly LogOnce _udpKinds = new(256);

    public RawCapture(GameSpySettings settings)
    {
        _ports = [.. settings.RawCapturePorts];
        _maxBytes = settings.RawCaptureMaxBytes;
        if (!string.IsNullOrWhiteSpace(settings.CaptureDir))
            _dir = Path.Combine(settings.CaptureDir, "raw");
    }

    public void Attach()
    {
        if (_ports.Count == 0)
            return;
        foreach (int port in _ports)
            if (!ServerController.Servers.Any(s => s.Port == port))
                Log.Warning("[raw] RawCapturePorts has {Port} but ServerAppSettings.json has no listener on it", port);
        CoreUnsecureSession.OnBytesReceived += OnTcpBytes;
        CoreUnsecureSession.OnDisconnectedEvent += OnTcpDisconnected;
        CoreUdpSession.OnBytesReceived += OnUdpBytes;
        Log.Information("[raw] capturing raw traffic on port(s) {Ports}{Where}", string.Join(", ", _ports.Order()),
            _dir is null ? " (log only: CaptureDir is empty)" : $" to {_dir}");
    }

    public void Detach()
    {
        CoreUnsecureSession.OnBytesReceived -= OnTcpBytes;
        CoreUnsecureSession.OnDisconnectedEvent -= OnTcpDisconnected;
        CoreUdpSession.OnBytesReceived -= OnUdpBytes;
        foreach (var key in _open.Keys)
            Close(key);
    }

    private void OnTcpBytes(object? sender, SessionBytesReceivedEventArgs e)
    {
        if (sender is not CoreUnsecureSession session || !_ports.Contains(session.Server.Port))
            return;
        var data = e.Data.Span;
        string key = $"tcp:{session.Id}";
        bool first = !_open.ContainsKey(key);
        if (first)
        {
            Log.Information("[raw] TCP {Port} from {Peer}: first {Len} bytes {Hex} |{Text}|{Tls}",
                session.Server.Port, session.Socket?.RemoteEndPoint, data.Length, Hex(data), Printable(data), DescribeHello(data));
            Open(key, $"{session.Server.Port}_tcp_{Peer(session.Socket?.RemoteEndPoint)}");
        }
        else
        {
            Log.Debug("[raw] TCP {Port} from {Peer}: {Len} more bytes {Hex}",
                session.Server.Port, session.Socket?.RemoteEndPoint, data.Length, Hex(data));
        }
        Write(key, data, framed: false);
    }

    private void OnTcpDisconnected(object? sender, SessionGuidEventArgs e)
    {
        string key = $"tcp:{e.Id}";
        if (_open.ContainsKey(key))
        {
            Log.Information("[raw] TCP connection closed after {Bytes} bytes from the client",
                _written.GetValueOrDefault(key));
            Close(key);
        }
    }

    private void OnUdpBytes(object? sender, SessionBytesReceivedEventArgs e)
    {
        if (sender is not CoreUdpSession session || !_ports.Contains(session.Server.Port))
            return;
        var data = e.Data.Span;
        int port = session.Server.Port;
        // One log line per (port, peer, first two bytes): enough to see each packet kind once per client.
        string kind = data.Length >= 2 ? Convert.ToHexString(data[..2]) : Convert.ToHexString(data);
        if (_udpKinds.First($"{port}|{session.EndPoint}|{kind}", () => Log.Information("[raw] UDP kind log is full; later kinds are only written to file")))
            Log.Information("[raw] UDP {Port} from {Peer}: {Len} bytes {Hex} |{Text}|",
                port, session.EndPoint, data.Length, Hex(data), Printable(data));
        string key = $"udp:{port}:{session.EndPoint}";
        if (!_open.ContainsKey(key))
            Open(key, $"{port}_udp_{Peer(session.EndPoint)}");
        Write(key, data, framed: true);
    }

    private void Open(string key, string name)
    {
        if (_dir is null)
        {
            _open.TryAdd(key, Stream.Null);
            return;
        }
        try
        {
            Directory.CreateDirectory(_dir);
            var path = Path.Combine(_dir, $"{DateTime.UtcNow:yyyyMMdd-HHmmss-fff}_{name}.bin");
            _open.TryAdd(key, new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read));
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "[raw] could not open a capture file in {Dir}", _dir);
            _open.TryAdd(key, Stream.Null);
        }
    }

    private void Write(string key, ReadOnlySpan<byte> data, bool framed)
    {
        if (!_open.TryGetValue(key, out var stream))
            return;
        int length = data.Length;
        long total = _written.AddOrUpdate(key, length, (_, n) => n + length);
        if (total - length >= _maxBytes)
            return;
        lock (stream)
        {
            try
            {
                if (framed)
                {
                    Span<byte> len = stackalloc byte[2];
                    BinaryPrimitives.WriteUInt16BigEndian(len, (ushort)Math.Min(data.Length, ushort.MaxValue));
                    stream.Write(len);
                }
                stream.Write(data);
                stream.Flush();
            }
            catch (Exception ex)
            {
                Log.Warning(ex, "[raw] capture write failed");
            }
        }
    }

    private void Close(string key)
    {
        if (_open.TryRemove(key, out var stream))
            lock (stream)
                stream.Dispose();
        _written.TryRemove(key, out _);
    }

    /// <summary>
    /// " TLS ClientHello ..." for an SSL 3.0/TLS handshake record or an SSLv2-format
    /// hello, else "". Layouts: RFC 5246 7.4.1.2 and the SSL 2.0 CLIENT-HELLO.
    /// </summary>
    internal static string DescribeHello(ReadOnlySpan<byte> d)
    {
        try
        {
            if (d.Length >= 11 && d[0] == 0x16 && d[5] == 0x01)
            {
                int p = 9;
                string client = $"{d[p]}.{d[p + 1]}";
                p += 2 + 32;
                p += 1 + d[p];
                int n = BinaryPrimitives.ReadUInt16BigEndian(d[p..]);
                p += 2;
                var suites = new List<string>();
                for (int i = 0; i + 1 < n && p + i + 1 < d.Length; i += 2)
                    suites.Add($"0x{BinaryPrimitives.ReadUInt16BigEndian(d[(p + i)..]):X4}");
                return $" TLS ClientHello: record {d[1]}.{d[2]}, client {client}, suites {string.Join(' ', suites)}";
            }
            if (d.Length >= 11 && (d[0] & 0x80) != 0 && d[2] == 0x01)
            {
                int specLen = BinaryPrimitives.ReadUInt16BigEndian(d[5..]);
                var specs = new List<string>();
                for (int i = 0; i + 2 < specLen && 11 + i + 2 < d.Length; i += 3)
                    specs.Add($"0x{d[11 + i]:X2}{d[12 + i]:X2}{d[13 + i]:X2}");
                return $" SSLv2-format ClientHello: client {d[3]}.{d[4]}, cipher specs {string.Join(' ', specs)}";
            }
        }
        catch (Exception e) when (e is ArgumentOutOfRangeException or IndexOutOfRangeException)
        {
        }
        return "";
    }

    private static string Hex(ReadOnlySpan<byte> d) =>
        Convert.ToHexString(d[..Math.Min(d.Length, PreviewBytes)]) + (d.Length > PreviewBytes ? "…" : "");

    private static string Printable(ReadOnlySpan<byte> d)
    {
        var sb = new StringBuilder();
        foreach (byte b in d[..Math.Min(d.Length, PreviewBytes)])
            sb.Append(b is >= 0x20 and < 0x7F ? (char)b : '.');
        return sb.ToString();
    }

    private static string Peer(EndPoint? ep) =>
        ep is IPEndPoint ip ? $"{ip.Address}-{ip.Port}" : "unknown";
}
