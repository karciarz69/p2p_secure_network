using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using p2p_core.crypto;
using p2p_core.protocol;

namespace p2p_core.network;

public sealed class p2p_node_server : IAsyncDisposable
{
    private readonly int _requested_port;
    private readonly TimeSpan _gossip_interval;
    private readonly TimeSpan _heartbeat_interval;
    private readonly int _pow_difficulty_bits;

    private readonly ConcurrentDictionary<string, peer_connection> _connections = new();
    private readonly ConcurrentDictionary<string, peer_endpoint> _known_peers = new();
    private readonly ConcurrentDictionary<string, byte> _connecting_targets = new();

    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private CancellationToken _shutdown_token = CancellationToken.None;
    private int _rejected_signatures_count;
    private int _rejected_pow_count;
    private int _rejected_banned_count;

    public node_identity identity { get; }
    public string advertise_host { get; }
    public int listen_port { get; private set; }
    public int pow_difficulty_bits => _pow_difficulty_bits;
    public int rejected_signatures_count => Volatile.Read(ref _rejected_signatures_count);
    public int rejected_pow_count => Volatile.Read(ref _rejected_pow_count);
    public int rejected_banned_count => Volatile.Read(ref _rejected_banned_count);

    public Func<string, bool>? is_peer_banned { get; set; }

    public event Action<string>? on_log;
    public event Func<peer_connection, message_envelope, Task>? on_message_received;
    public event Func<peer_connection, Task>? on_peer_connected;

    public p2p_node_server(
        node_identity identity,
        string advertise_host = "127.0.0.1",
        int listen_port = 0,
        TimeSpan? gossip_interval = null,
        TimeSpan? heartbeat_interval = null,
        int pow_difficulty_bits = 0)
    {
        this.identity = identity;
        this.advertise_host = advertise_host;
        _requested_port = listen_port;
        _gossip_interval = gossip_interval ?? TimeSpan.FromSeconds(5);
        _heartbeat_interval = heartbeat_interval ?? TimeSpan.FromSeconds(10);
        _pow_difficulty_bits = pow_difficulty_bits;
    }

    public IReadOnlyCollection<peer_endpoint> get_connected_peers()
    {
        return _connections.Values
            .Where(c => c.remote_endpoint is not null)
            .Select(c => c.remote_endpoint!)
            .ToList();
    }

    public IReadOnlyCollection<peer_endpoint> get_known_peers()
    {
        return _known_peers.Values.ToList();
    }

    public Task start_async(CancellationToken external_token = default)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(external_token);
        var server_ct = _cts.Token;
        _shutdown_token = server_ct;

        _listener = new TcpListener(IPAddress.Any, _requested_port);
        _listener.Start();
        listen_port = ((IPEndPoint)_listener.LocalEndpoint).Port;

        string pow_info = _pow_difficulty_bits > 0
            ? $" [PoW: {_pow_difficulty_bits}b, nonce={identity.pow_nonce}]"
            : string.Empty;

        log($"Uruchomiono węzeł {identity.short_id} na {advertise_host}:{listen_port}{pow_info}");

        _ = Task.Run(() => accept_loop_async(server_ct), server_ct);
        _ = Task.Run(() => gossip_loop_async(server_ct), server_ct);
        _ = Task.Run(() => heartbeat_loop_async(server_ct), server_ct);

        return Task.CompletedTask;
    }

    public async Task<bool> connect_to_peer_async(string host, int port, CancellationToken cancellation_token = default)
    {
        var server_ct = _shutdown_token;
        if (server_ct.IsCancellationRequested)
        {
            return false;
        }

        if (string.Equals(host, advertise_host, StringComparison.OrdinalIgnoreCase) && port == listen_port)
        {
            return false;
        }

        string target_key = $"{host}:{port}";
        if (!_connecting_targets.TryAdd(target_key, 0))
        {
            return false;
        }

        TcpClient? tcp_client = null;
        try
        {
            tcp_client = new TcpClient();
            using var timeout_cts = CancellationTokenSource.CreateLinkedTokenSource(
                cancellation_token,
                server_ct
            );
            timeout_cts.CancelAfter(TimeSpan.FromSeconds(5));

            await tcp_client.ConnectAsync(host, port, timeout_cts.Token);

            if (server_ct.IsCancellationRequested)
            {
                tcp_client.Dispose();
                return false;
            }

            var connected_client = tcp_client;
            tcp_client = null;
            _ = Task.Run(() => handle_connection_async(connected_client, is_outbound: true, server_ct));
            return true;
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
        {
            tcp_client?.Dispose();
            return false;
        }
        catch (Exception ex)
        {
            tcp_client?.Dispose();
            log($"Nie udało się połączyć z {target_key}: {ex.Message}");
            return false;
        }
        finally
        {
            _connecting_targets.TryRemove(target_key, out _);
        }
    }

    public bool disconnect_peer(string peer_id, string reason = "rozłączono")
    {
        _known_peers.TryRemove(peer_id, out _);

        if (_connections.TryRemove(peer_id, out var connection))
        {
            log($"Zerwano połączenie z {peer_id[..12]} ({reason}).");
            connection.Dispose();
            return true;
        }

        return false;
    }

    public async Task broadcast_async(
        message_envelope signed_envelope,
        CancellationToken cancellation_token = default,
        string? exclude_peer_id = null)
    {
        foreach (var (peer_id, connection) in _connections)
        {
            if (exclude_peer_id is not null && peer_id == exclude_peer_id)
            {
                continue;
            }

            try
            {
                await connection.send_async(signed_envelope, cancellation_token);
            }
            catch
            {
                
            }
        }
    }

    public async Task<bool> send_to_peer_async(
        string peer_id,
        message_envelope signed_envelope,
        CancellationToken cancellation_token = default)
    {
        if (!_connections.TryGetValue(peer_id, out var connection))
        {
            return false;
        }

        try
        {
            await connection.send_async(signed_envelope, cancellation_token);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private async Task accept_loop_async(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener is not null)
        {
            try
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(ct);
                _ = Task.Run(() => handle_connection_async(client, is_outbound: false, ct), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                log($"Błąd akceptowania połączenia TCP: {ex.Message}");
            }
        }
    }

    private async Task handle_connection_async(TcpClient tcp_client, bool is_outbound, CancellationToken ct)
    {
        var connection = new peer_connection(tcp_client, is_outbound);
        string? remote_peer_id = null;

        try
        {
            if (is_outbound)
            {
                await send_hello_async(connection, ct);
            }

            var hello_envelope = await connection.read_async(ct);
            if (hello_envelope is null || hello_envelope.type != message_type.HELLO)
            {
                log("Odrzucono połączenie: pierwsza ramka nie jest typu HELLO.");
                connection.Dispose();
                return;
            }

            var hello_data = hello_envelope.deserialize_payload<hello_payload>();
            if (hello_data is null || !signature_verifier.verify_envelope(hello_envelope, hello_data.public_key_base64))
            {
                Interlocked.Increment(ref _rejected_signatures_count);
                log("ODRZUCONO HELLO: niepoprawny podpis Ed25519 lub niezgodny peer_id!");
                connection.Dispose();
                return;
            }

            remote_peer_id = hello_envelope.sender_id;
            if (remote_peer_id == identity.peer_id)
            {
                connection.Dispose();
                return;
            }

            if (is_peer_banned?.Invoke(remote_peer_id) == true)
            {
                Interlocked.Increment(ref _rejected_banned_count);
                log($"ODRZUCONO POŁĄCZENIE: węzeł {remote_peer_id[..12]} znajduje się na liście banów.");
                connection.Dispose();
                return;
            }

            if (_pow_difficulty_bits > 0 &&
                !proof_of_work.verify(hello_data.public_key_base64, hello_data.pow_nonce, _pow_difficulty_bits))
            {
                Interlocked.Increment(ref _rejected_pow_count);
                log($"ODRZUCONO HELLO od {remote_peer_id[..12]}: niepoprawny Proof-of-Work (wymagane {_pow_difficulty_bits} zerowych bitów).");
                connection.Dispose();
                return;
            }

            var remote_endpoint = new peer_endpoint(
                remote_peer_id,
                hello_data.listen_host,
                hello_data.listen_port,
                hello_data.public_key_base64
            );
            connection.remote_endpoint = remote_endpoint;
            _known_peers[remote_peer_id] = remote_endpoint;

            if (!is_outbound)
            {
                await send_hello_async(connection, ct);
            }

            if (!register_connection(remote_peer_id, connection))
            {
                connection.Dispose();
                return;
            }

            string security_tag = _pow_difficulty_bits > 0
                ? $"[Ed25519 OK | PoW {_pow_difficulty_bits}b OK]"
                : "[Ed25519 OK]";

            log($"Połączono z sąsiadem {remote_peer_id[..12]} ({remote_endpoint.host}:{remote_endpoint.port}) {security_tag}");

            await send_peer_list_async(connection, ct);

            if (on_peer_connected is not null)
            {
                await on_peer_connected.Invoke(connection);
            }

            while (!ct.IsCancellationRequested)
            {
                var envelope = await connection.read_async(ct);
                if (envelope is null)
                {
                    break;
                }

                if (is_peer_banned?.Invoke(remote_peer_id) == true)
                {
                    break;
                }

                if (envelope.sender_id != remote_peer_id ||
                    !signature_verifier.verify_envelope(envelope, remote_endpoint.public_key_base64))
                {
                    Interlocked.Increment(ref _rejected_signatures_count);
                    log($"ALARM BEZPIECZEŃSTWA: odrzucono ramkę {envelope.type} od {remote_peer_id[..12]} (błędny podpis Ed25519).");
                    continue;
                }

                connection.last_seen_utc = DateTimeOffset.UtcNow;
                await dispatch_message_async(connection, envelope, ct);
            }
        }
        catch (OperationCanceledException)
        {

        }
        catch (Exception ex) when (ex is IOException or SocketException or InvalidDataException or ObjectDisposedException)
        {
            if (remote_peer_id is not null && is_peer_banned?.Invoke(remote_peer_id) != true)
            {
                log($"Rozłączono sąsiada {remote_peer_id[..12]} ({ex.Message})");
            }
        }
        finally
        {
            if (remote_peer_id is not null)
            {
                _connections.TryRemove(KeyValuePair.Create(remote_peer_id, connection));
            }
            connection.Dispose();
        }
    }

    private bool register_connection(string remote_peer_id, peer_connection new_connection)
    {
        bool prefer_outbound = string.CompareOrdinal(identity.peer_id, remote_peer_id) < 0;

        while (true)
        {
            if (_connections.TryAdd(remote_peer_id, new_connection))
            {
                return true;
            }

            if (!_connections.TryGetValue(remote_peer_id, out var existing))
            {
                continue;
            }

            bool new_is_preferred = new_connection.is_outbound == prefer_outbound;
            bool existing_is_preferred = existing.is_outbound == prefer_outbound;

            if (!(new_is_preferred && !existing_is_preferred))
            {
                return false;
            }

            if (_connections.TryUpdate(remote_peer_id, new_connection, existing))
            {
                existing.Dispose();
                return true;
            }
        }
    }

    private async Task dispatch_message_async(peer_connection connection, message_envelope envelope, CancellationToken ct)
    {
        switch (envelope.type)
        {
            case message_type.PEER_LIST:
                handle_peer_list(envelope, ct);
                break;

            case message_type.HEARTBEAT:
                break;

            default:
                if (on_message_received is not null)
                {
                    await on_message_received.Invoke(connection, envelope);
                }
                break;
        }
    }

    private void handle_peer_list(message_envelope envelope, CancellationToken ct)
    {
        var payload = envelope.deserialize_payload<peer_list_payload>();
        if (payload is null)
        {
            return;
        }

        foreach (var peer in payload.peers)
        {
            if (peer.peer_id == identity.peer_id || is_peer_banned?.Invoke(peer.peer_id) == true)
            {
                continue;
            }

            _known_peers[peer.peer_id] = peer;

            if (!_connections.ContainsKey(peer.peer_id))
            {
                _ = Task.Run(() => connect_to_peer_async(peer.host, peer.port, ct), ct);
            }
        }
    }

    private Task send_hello_async(peer_connection connection, CancellationToken ct)
    {
        var payload = new hello_payload(
            public_key_base64: identity.public_key_base64,
            listen_host: advertise_host,
            listen_port: listen_port,
            pow_nonce: identity.pow_nonce
        );

        var envelope = identity.create_signed_envelope(message_type.HELLO, payload);
        return connection.send_async(envelope, ct);
    }

    private Task send_peer_list_async(peer_connection connection, CancellationToken ct)
    {
        string? recipient_id = connection.remote_endpoint?.peer_id;
        var peers_to_share = _known_peers.Values
            .Where(p =>
                p.peer_id != recipient_id &&
                p.peer_id != identity.peer_id &&
                is_peer_banned?.Invoke(p.peer_id) != true)
            .ToList();

        if (peers_to_share.Count == 0)
        {
            return Task.CompletedTask;
        }

        var envelope = identity.create_signed_envelope(
            message_type.PEER_LIST,
            new peer_list_payload(peers_to_share)
        );
        return connection.send_async(envelope, ct);
    }

    private async Task gossip_loop_async(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(_gossip_interval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                foreach (var connection in _connections.Values)
                {
                    try
                    {
                        await send_peer_list_async(connection, ct);
                    }
                    catch { }
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task heartbeat_loop_async(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(_heartbeat_interval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                var payload = new heartbeat_payload(
                    active_connections: _connections.Count,
                    shared_files_count: 0
                );
                var envelope = identity.create_signed_envelope(message_type.HEARTBEAT, payload);
                await broadcast_async(envelope, ct);
            }
        }
        catch (OperationCanceledException) { }
    }

    private void log(string message)
    {
        on_log?.Invoke($"[{DateTime.Now:HH:mm:ss}] [{identity.short_id}] {message}");
    }

    public ValueTask DisposeAsync()
    {
        _cts?.Cancel();
        try { _listener?.Stop(); } catch { }

        foreach (var connection in _connections.Values)
        {
            connection.Dispose();
        }
        _connections.Clear();
        _cts?.Dispose();

        return ValueTask.CompletedTask;
    }
}