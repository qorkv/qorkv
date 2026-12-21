using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace Qorkv.Client;

/// <summary>
/// Zero-dependency async RESP2/3 client for QorKV (Core Key-Value Engine).
/// Supports TLS 1.3, tenant AUTH, RESP3 HELLO, KV, SQL Document, AI Vector, and Delayed Queue commands.
/// </summary>
public sealed class QorkvClient : IAsyncDisposable, IDisposable
{
    private readonly TcpClient _tcp;
    private readonly Stream _stream;
    private readonly BufferedStream _reader;
    private bool _disposed;

    private QorkvClient(TcpClient tcp, Stream stream)
    {
        _tcp = tcp;
        _stream = stream;
        _reader = new BufferedStream(stream, 65536);
    }

    public static async Task<QorkvClient> ConnectAsync(
        string host = "127.0.0.1",
        int port = 6381,
        bool useTls = false,
        string? tenantToken = null,
        CancellationToken ct = default)
    {
        var tcp = new TcpClient { NoDelay = true };
        await tcp.ConnectAsync(host, port, ct).ConfigureAwait(false);

        Stream stream = tcp.GetStream();
        if (useTls)
        {
            var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host
            }, ct).ConfigureAwait(false);
            stream = ssl;
        }

        var client = new QorkvClient(tcp, stream);
        if (!string.IsNullOrEmpty(tenantToken))
        {
            await client.AuthAsync(tenantToken, ct).ConfigureAwait(false);
        }
        return client;
    }

    public Task<object?> AuthAsync(string token, CancellationToken ct = default)
        => CommandAsync(ct, "AUTH", token);

    public Task<object?> HelloAsync(int protoVersion = 3, CancellationToken ct = default)
        => CommandAsync(ct, "HELLO", protoVersion.ToString(CultureInfo.InvariantCulture));

    public async Task<string?> GetAsync(string key, CancellationToken ct = default)
        => await CommandAsync(ct, "GET", key).ConfigureAwait(false) as string;

    public async Task<bool> SetAsync(string key, string value, int? ttlSeconds = null, CancellationToken ct = default)
    {
        var res = ttlSeconds is > 0
            ? await CommandAsync(ct, "SET", key, value, "EX", ttlSeconds.Value.ToString(CultureInfo.InvariantCulture)).ConfigureAwait(false)
            : await CommandAsync(ct, "SET", key, value).ConfigureAwait(false);
        return string.Equals(res as string, "OK", StringComparison.OrdinalIgnoreCase);
    }

    public async Task<long> DelAsync(params string[] keys)
    {
        if (keys.Length == 0) return 0;
        var args = new string[keys.Length + 1];
        args[0] = "DEL";
        Array.Copy(keys, 0, args, 1, keys.Length);
        var res = await CommandAsync(CancellationToken.None, args).ConfigureAwait(false);
        return res is long n ? n : 0;
    }

    public Task<object?> QueryAsync(string sql, CancellationToken ct = default)
        => CommandAsync(ct, "QOR.SQL", sql);

    public Task<object?> VecSearchAsync(string index, float[] vector, int topK = 5, CancellationToken ct = default)
    {
        var vecCsv = string.Join(",", vector.Select(v => v.ToString("R", CultureInfo.InvariantCulture)));
        return CommandAsync(ct, "VEC.SEARCH", index, vecCsv, topK.ToString(CultureInfo.InvariantCulture));
    }

    public Task<object?> QueuePushAsync(string queue, string payload, int delaySeconds = 0, CancellationToken ct = default)
        => CommandAsync(ct, "QOR.QUEUE.PUSH", queue, payload, delaySeconds.ToString(CultureInfo.InvariantCulture));

    public async Task<object?> CommandAsync(CancellationToken ct, params string[] args)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var sb = new StringBuilder();
        sb.Append('*').Append(args.Length).Append("\r\n");
        foreach (var arg in args)
        {
            var bytes = Encoding.UTF8.GetBytes(arg);
            sb.Append('$').Append(bytes.Length).Append("\r\n").Append(arg).Append("\r\n");
        }

        var wire = Encoding.UTF8.GetBytes(sb.ToString());
        await _stream.WriteAsync(wire, ct).ConfigureAwait(false);
        await _stream.FlushAsync(ct).ConfigureAwait(false);

        return await ReadRespAsync(ct).ConfigureAwait(false);
    }

    private async Task<object?> ReadRespAsync(CancellationToken ct)
    {
        int prefix = ReadByteStrict();
        return prefix switch
        {
            '+' => ReadLine(),
            '-' => throw new InvalidOperationException($"QorKV error: {ReadLine()}"),
            ':' => long.Parse(ReadLine(), CultureInfo.InvariantCulture),
            '$' => ReadBulkString(),
            '*' => await ReadArrayAsync(ct).ConfigureAwait(false),
            '%' => await ReadMapAsync(ct).ConfigureAwait(false),
            '_' => SkipLineNull(),
            _ => throw new InvalidDataException($"Unexpected RESP prefix: {(char)prefix}")
        };
    }

    private object? SkipLineNull()
    {
        _ = ReadLine();
        return null;
    }

    private string? ReadBulkString()
    {
        int len = int.Parse(ReadLine(), CultureInfo.InvariantCulture);
        if (len < 0) return null;

        var buf = new byte[len];
        int offset = 0;
        while (offset < len)
        {
            int n = _reader.Read(buf, offset, len - offset);
            if (n <= 0) throw new EndOfStreamException("Unexpected EOF reading bulk string");
            offset += n;
        }
        // Consume trailing CRLF
        _ = ReadByteStrict();
        _ = ReadByteStrict();
        return Encoding.UTF8.GetString(buf);
    }

    private async Task<List<object?>?> ReadArrayAsync(CancellationToken ct)
    {
        int count = int.Parse(ReadLine(), CultureInfo.InvariantCulture);
        if (count < 0) return null;

        var list = new List<object?>(count);
        Exception? firstError = null;
        for (int i = 0; i < count; i++)
        {
            try
            {
                list.Add(await ReadRespAsync(ct).ConfigureAwait(false));
            }
            catch (InvalidOperationException ex)
            {
                // Drain remaining array elements to keep TCP stream synchronized
                firstError ??= ex;
                list.Add(null);
            }
        }
        if (firstError is not null) throw firstError;
        return list;
    }

    private async Task<Dictionary<string, object?>?> ReadMapAsync(CancellationToken ct)
    {
        int pairs = int.Parse(ReadLine(), CultureInfo.InvariantCulture);
        if (pairs < 0) return null;

        var map = new Dictionary<string, object?>(pairs, StringComparer.Ordinal);
        for (int i = 0; i < pairs; i++)
        {
            var key = (await ReadRespAsync(ct).ConfigureAwait(false))?.ToString() ?? string.Empty;
            var val = await ReadRespAsync(ct).ConfigureAwait(false);
            map[key] = val;
        }
        return map;
    }

    private string ReadLine()
    {
        using var ms = new MemoryStream(64);
        while (true)
        {
            int b = ReadByteStrict();
            if (b == '\r')
            {
                int lf = ReadByteStrict();
                if (lf == '\n') break;
                ms.WriteByte((byte)b);
                ms.WriteByte((byte)lf);
            }
            else
            {
                ms.WriteByte((byte)b);
            }
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private int ReadByteStrict()
    {
        int b = _reader.ReadByte();
        if (b < 0) throw new EndOfStreamException("QorKV connection closed");
        return b;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _reader.Dispose();
        _stream.Dispose();
        _tcp.Dispose();
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
