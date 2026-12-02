using System.Buffers.Binary;
using System.Net.Sockets;
using System.Text;

namespace p2p_core.security;

public sealed class clamav_scanner : imalware_scanner
{
    private readonly string _host;
    private readonly int _port;
    private readonly TimeSpan _timeout;

    public string scanner_name => $"ClamAV({_host}:{_port})";

    public clamav_scanner(string host = "127.0.0.1", int port = 3310, TimeSpan? timeout = null)
    {
        _host = host;
        _port = port;
        _timeout = timeout ?? TimeSpan.FromSeconds(15);
    }

    public async Task<av_scan_verdict> scan_file_async(string file_path, CancellationToken cancellation_token = default)
    {
        using var timeout_cts = CancellationTokenSource.CreateLinkedTokenSource(cancellation_token);
        timeout_cts.CancelAfter(_timeout);
        var ct = timeout_cts.Token;

        try
        {
            using var tcp_client = new TcpClient();
            await tcp_client.ConnectAsync(_host, _port, ct);
            await using var net_stream = tcp_client.GetStream();

            byte[] command = Encoding.ASCII.GetBytes("zINSTREAM\0");
            await net_stream.WriteAsync(command, ct);

            byte[] length_buf = new byte[4];
            byte[] chunk_buf = new byte[8192];

            await using (var file_stream = new FileStream(file_path, FileMode.Open, FileAccess.Read, FileShare.Read, 8192, useAsync: true))
            {
                int bytes_read;
                while ((bytes_read = await file_stream.ReadAsync(chunk_buf, ct)) > 0)
                {
                    BinaryPrimitives.WriteUInt32BigEndian(length_buf, (uint)bytes_read);
                    await net_stream.WriteAsync(length_buf, ct);
                    await net_stream.WriteAsync(chunk_buf.AsMemory(0, bytes_read), ct);
                }
            }

            Array.Clear(length_buf);
            await net_stream.WriteAsync(length_buf, ct);
            await net_stream.FlushAsync(ct);

            string response = await read_null_terminated_response_async(net_stream, ct);
            return parse_clamd_response(response);
        }
        catch (Exception ex) when (ex is SocketException or IOException or OperationCanceledException)
        {
            return new av_scan_verdict(false, $"ClamAV niedostępny ({ex.Message})", scanner_available: false);
        }
    }

    private static async Task<string> read_null_terminated_response_async(NetworkStream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        byte[] buffer = new byte[256];

        while (ms.Length < 4096)
        {
            int read = await stream.ReadAsync(buffer, ct);
            if (read == 0)
            {
                break;
            }

            int zero_index = Array.IndexOf(buffer, (byte)0, 0, read);
            if (zero_index >= 0)
            {
                ms.Write(buffer, 0, zero_index);
                break;
            }

            ms.Write(buffer, 0, read);
        }

        return Encoding.ASCII.GetString(ms.ToArray()).Trim();
    }

    private static av_scan_verdict parse_clamd_response(string response)
    {
        if (response.EndsWith("FOUND", StringComparison.OrdinalIgnoreCase))
        {
            string threat = response;
            int colon_index = threat.IndexOf(':');
            if (colon_index >= 0)
            {
                threat = threat[(colon_index + 1)..].Trim();
            }

            if (threat.EndsWith("FOUND", StringComparison.OrdinalIgnoreCase))
            {
                threat = threat[..^"FOUND".Length].Trim();
            }

            return new av_scan_verdict(true, threat, scanner_available: true);
        }

        if (response.EndsWith("OK", StringComparison.OrdinalIgnoreCase))
        {
            return new av_scan_verdict(false, null, scanner_available: true);
        }

        return new av_scan_verdict(false, $"Nieoczekiwana odpowiedź ClamAV: {response}", scanner_available: false);
    }
}