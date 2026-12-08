using p2p_core.network;
using p2p_core.protocol;
using p2p_core.security;
using p2p_core.storage;

namespace p2p_core.reputation;

public sealed class reputation_service : IDisposable
{
    private readonly p2p_node_server _node;
    private readonly TimeSpan _sync_interval;
    private readonly CancellationTokenSource _cts = new();
    private readonly CancellationToken _ct;

    public reputation_store store { get; }

    public event Action<string>? on_log;
    public event Action<string, double, string>? on_peer_banned; // (peer_id, score, reason)

    public reputation_service(
        p2p_node_server node,
        file_transfer_service? transfer = null,
        security_service? security = null,
        reputation_store? store = null,
        TimeSpan? sync_interval = null)
    {
        _node = node;
        this.store = store ?? new reputation_store();
        _sync_interval = sync_interval ?? TimeSpan.FromSeconds(5);

        _node.is_peer_banned = this.store.is_banned;
        _node.on_peer_connected += handle_peer_connected_async;
        _node.on_message_received += handle_message_async;

        if (transfer is not null)
        {
            transfer.on_valid_chunk_received += handle_valid_chunk;
            transfer.on_corrupted_chunk_detected += handle_corrupted_chunk;
            transfer.on_offer_blocked_by_blacklist += (peer_id, file_sha256, file_name) =>
                handle_direct_malware(peer_id, file_sha256, $"Blacklisted offer: {file_name}");
        }

        if (security is not null)
        {
            security.on_malware_detected += handle_direct_malware;
            security.on_malware_alert_received += handle_malware_alert_received;
        }

        _ct = _cts.Token;
        _ = Task.Run(() => sync_loop_async(_ct), _ct);
    }

    public async Task sync_now_async(CancellationToken cancellation_token = default)
    {
        var scores = store.get_direct_opinions_to_share();
        if (scores.Count == 0)
        {
            return;
        }

        var envelope = _node.identity.create_signed_envelope(
            message_type.REPUTATION_SYNC,
            new reputation_sync_payload(scores)
        );

        await _node.broadcast_async(envelope, cancellation_token);
    }

    private Task handle_peer_connected_async(peer_connection connection)
    {
        if (connection.remote_endpoint is not null)
        {
            store.register_peer(connection.remote_endpoint.peer_id);
        }

        return Task.CompletedTask;
    }

    private void handle_valid_chunk(string provider_id, string file_sha256, int chunk_index)
    {
        if (!is_valid_remote_peer(provider_id))
        {
            return;
        }

        store.record_valid_chunk(provider_id);
    }

    private void handle_corrupted_chunk(string provider_id, string file_sha256, int chunk_index)
    {
        if (!is_valid_remote_peer(provider_id))
        {
            return;
        }

        var result = store.record_corrupted_chunk(provider_id);
        log($"REPUTACJA: kara dla {short_id(provider_id)} za uszkodzony blok #{chunk_index} -> ocena: {result.effective_score:F2}");
        enforce_ban_if_needed(provider_id, result, "uszkodzony blok SHA-256");
    }

    private void handle_direct_malware(string suspect_peer_id, string file_sha256, string reason)
    {
        if (!is_valid_remote_peer(suspect_peer_id))
        {
            return;
        }

        var result = store.record_direct_malware(suspect_peer_id, reason);
        log($"REPUTACJA: surowa kara dla {short_id(suspect_peer_id)} za malware ({reason}) -> ocena: {result.effective_score:F2}");
        enforce_ban_if_needed(suspect_peer_id, result, $"malware: {reason}");
    }

    private void handle_malware_alert_received(string reporter_peer_id, malware_alert_payload payload)
    {
        if (!is_valid_remote_peer(payload.suspect_peer_id))
        {
            return;
        }

        var result = store.record_peer_opinion(
            reporter_peer_id,
            payload.suspect_peer_id,
            store.config.malware_alert_opinion_score,
            $"MALWARE_ALERT od {short_id(reporter_peer_id)}"
        );

        log($"REPUTACJA (alert): {short_id(reporter_peer_id)} zgłosił {short_id(payload.suspect_peer_id)} -> ocena: {result.effective_score:F2}");
        enforce_ban_if_needed(payload.suspect_peer_id, result, $"MALWARE_ALERT ({payload.detector_reason})");
    }

    private Task handle_message_async(peer_connection connection, message_envelope envelope)
    {
        if (envelope.type != message_type.REPUTATION_SYNC)
        {
            return Task.CompletedTask;
        }

        var payload = envelope.deserialize_payload<reputation_sync_payload>();
        if (payload is null || payload.peer_scores.Count == 0)
        {
            return Task.CompletedTask;
        }

        foreach (var (target_peer_id, reported_score) in payload.peer_scores)
        {
            if (!is_valid_remote_peer(target_peer_id) || target_peer_id == envelope.sender_id)
            {
                continue;
            }

            var result = store.record_peer_opinion(
                envelope.sender_id,
                target_peer_id,
                reported_score,
                $"REPUTATION_SYNC od {short_id(envelope.sender_id)}"
            );

            enforce_ban_if_needed(target_peer_id, result, "niska reputacja przechodnia (REPUTATION_SYNC)");
        }

        return Task.CompletedTask;
    }

    private void enforce_ban_if_needed(string peer_id, reputation_update_result result, string reason)
    {
        if (!result.newly_banned)
        {
            return;
        }

        log($"IZOLACJA WĘZŁA: zbanowano {short_id(peer_id)} (ocena: {result.effective_score:F2}, powód: {reason}). Zrywam połączenie TCP.");
        _node.disconnect_peer(peer_id, $"BAN ({reason})");
        on_peer_banned?.Invoke(peer_id, result.effective_score, reason);

        if (!_ct.IsCancellationRequested)
        {
            _ = Task.Run(() => sync_now_async(_ct), _ct);
        }
    }

    private async Task sync_loop_async(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(_sync_interval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                await sync_now_async(ct);
            }
        }
        catch (OperationCanceledException) { }
    }

    private bool is_valid_remote_peer(string peer_id)
    {
        return !string.IsNullOrWhiteSpace(peer_id) &&
               !string.Equals(peer_id, "unknown", StringComparison.OrdinalIgnoreCase) &&
               !string.Equals(peer_id, _node.identity.peer_id, StringComparison.Ordinal);
    }

    private static string short_id(string peer_id)
    {
        return peer_id.Length >= 12 ? peer_id[..12] : peer_id;
    }

    private void log(string message)
    {
        on_log?.Invoke($"[{DateTime.Now:HH:mm:ss}] [{_node.identity.short_id}] {message}");
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
    }
}