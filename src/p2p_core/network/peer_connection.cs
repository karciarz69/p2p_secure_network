using System.Net.Sockets;
using p2p_core.protocol;

namespace p2p_core.network;

public sealed class peer_connection : IDisposable
{
    private readonly TcpClient _tcp_client;
    private readonly NetworkStream _stream;
    private readonly SemaphoreSlim _write_lock = new(1, 1);
    private int _disposed;

    public peer_endpoint? remote_endpoint { get; set; }
    public bool is_outbound { get; }
    public DateTimeOffset last_seen_utc { get; set; } = DateTimeOffset.UtcNow;

    public peer_connection(TcpClient tcp_client, bool is_outbound)
    {
        _tcp_client = tcp_client;
        _stream = tcp_client.GetStream();
        this.is_outbound = is_outbound;
    }

    public async Task send_async(message_envelope envelope, CancellationToken cancellation_token = default)
    {
        if (Volatile.Read(ref _disposed) == 1)
        {
            return;
        }

        await _write_lock.WaitAsync(cancellation_token);
        try
        {
            if (Volatile.Read(ref _disposed) == 1)
            {
                return;
            }

            await frame_codec.write_frame_async(_stream, envelope, cancellation_token);
        }
        finally
        {
            _write_lock.Release();
        }
    }

    public Task<message_envelope?> read_async(CancellationToken cancellation_token = default)
    {
        return frame_codec.read_frame_async(_stream, cancellation_token);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
        {
            return;
        }

        try { _stream.Dispose(); } catch { }
        try { _tcp_client.Dispose(); } catch { }
        _write_lock.Dispose();
    }
}