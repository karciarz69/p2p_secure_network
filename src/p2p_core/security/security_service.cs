using p2p_core.network;
using p2p_core.protocol;
using p2p_core.storage;

namespace p2p_core.security;

public sealed class security_service
{
    private readonly p2p_node_server _node;
    private readonly storage_manager _storage;
    private readonly file_transfer_service _transfer;
    private readonly IReadOnlyList<imalware_scanner> _scanners;
    private readonly bool _require_all_scanners;

    private int _detected_threats_count;
    private int _received_alerts_count;

    public blacklist_store blacklist { get; }
    public int detected_threats_count => Volatile.Read(ref _detected_threats_count);
    public int received_alerts_count => Volatile.Read(ref _received_alerts_count);

    public event Action<string>? on_log;
    public event Action<string, string, string>? on_malware_detected; // (suspect_peer_id, file_sha256, reason)
    public event Action<string, malware_alert_payload>? on_malware_alert_received; // (reporter_peer_id, payload)

    public security_service(
        p2p_node_server node,
        storage_manager storage,
        file_transfer_service transfer,
        blacklist_store? blacklist = null,
        IEnumerable<imalware_scanner>? scanners = null,
        bool require_all_scanners = false)
    {
        _node = node;
        _storage = storage;
        _transfer = transfer;
        this.blacklist = blacklist ?? new blacklist_store();
        _scanners = scanners?.ToList() ?? [new local_signature_scanner()];
        _require_all_scanners = require_all_scanners;

        _transfer.is_hash_blacklisted = hash => this.blacklist.contains(hash);
        _node.on_message_received += handle_message_async;
    }

    public async Task<scan_result> download_and_verify_async(
        string hash_or_prefix,
        CancellationToken cancellation_token = default)
    {
        var offer = _storage.find_offer_by_hash_or_prefix(hash_or_prefix);
        if (offer is not null && blacklist.contains(offer.manifest.file_sha256))
        {
            log($"BLOKADA PRZED POBRANIEM: plik '{offer.manifest.file_name}' ({offer.manifest.file_sha256[..12]}) znajduje się już na czarnej liście.");
            return new scan_result(false, scan_status.BLOCKED_BLACKLIST, "Plik na czarnej liście (odrzucony przed pobraniem).");
        }

        var dl = await _transfer.download_file_async(hash_or_prefix, cancellation_token);
        if (dl.blocked_by_blacklist)
        {
            return new scan_result(false, scan_status.BLOCKED_BLACKLIST, dl.error_message ?? "Plik na czarnej liście.");
        }

        if (!dl.success || string.IsNullOrWhiteSpace(dl.quarantine_path) || dl.manifest is null)
        {
            return new scan_result(false, scan_status.DOWNLOAD_FAILED, dl.error_message ?? "Niepowodzenie pobierania.", null, dl.rejected_chunks);
        }

        string suspect_peer_id = dl.source_peer_ids?.FirstOrDefault() ?? "unknown";
        return await scan_quarantined_file_async(
            dl.quarantine_path,
            dl.manifest,
            suspect_peer_id,
            dl.rejected_chunks,
            cancellation_token
        );
    }

    public async Task<scan_result> scan_quarantined_file_async(
        string quarantine_path,
        file_manifest manifest,
        string suspect_peer_id,
        int rejected_chunks = 0,
        CancellationToken cancellation_token = default)
    {
        if (blacklist.contains(manifest.file_sha256))
        {
            delete_quarantine_file(quarantine_path);
            return new scan_result(false, scan_status.BLOCKED_BLACKLIST, "Skrót SHA-256 znajduje się na czarnej liście.", null, rejected_chunks);
        }

        // Etap 2: Analiza nagłówka binarnego (magic bytes) i rozszerzenia
        var magic_check = await magic_bytes_validator.validate_async(quarantine_path, manifest.file_name, cancellation_token);
        if (!magic_check.is_valid)
        {
            await handle_threat_detected_async(quarantine_path, manifest, suspect_peer_id, magic_check.reason, cancellation_token);
            return new scan_result(false, scan_status.BLOCKED_MAGIC_BYTES, magic_check.reason, null, rejected_chunks);
        }

        foreach (var scanner in _scanners)
        {
            var verdict = await scanner.scan_file_async(quarantine_path, cancellation_token);

            if (!verdict.scanner_available)
            {
                log($"OSTRZEŻENIE: skaner {scanner.scanner_name} niedostępny ({verdict.threat_name}).");
                if (_require_all_scanners)
                {
                    delete_quarantine_file(quarantine_path);
                    return new scan_result(false, scan_status.SCAN_ERROR, $"Wymagany skaner {scanner.scanner_name} jest niedostępny.", null, rejected_chunks);
                }
                continue;
            }

            if (verdict.is_infected)
            {
                string reason = $"{scanner.scanner_name}: {verdict.threat_name ?? "Malware"}";
                await handle_threat_detected_async(quarantine_path, manifest, suspect_peer_id, reason, cancellation_token);
                return new scan_result(false, scan_status.BLOCKED_ANTIVIRUS, reason, null, rejected_chunks);
            }
        }

        string verified_path = _storage.promote_to_verified(quarantine_path, manifest.file_sha256, manifest.file_name);
        log($"BEZPIECZNY PLIK: '{manifest.file_name}' przeszedł pełny potok skanowania -> przeniesiono do verified/{Path.GetFileName(verified_path)}");
        return new scan_result(true, scan_status.CLEAN, "Plik zweryfikowany pomyślnie.", verified_path, rejected_chunks);
    }

    private async Task handle_threat_detected_async(
        string quarantine_path,
        file_manifest manifest,
        string suspect_peer_id,
        string reason,
        CancellationToken cancellation_token)
    {
        Interlocked.Increment(ref _detected_threats_count);
        delete_quarantine_file(quarantine_path);

        blacklist.add(new blacklist_entry(
            file_sha256: manifest.file_sha256,
            file_name: manifest.file_name,
            reason: reason,
            suspect_peer_id: suspect_peer_id,
            reported_by_peer_id: _node.identity.peer_id,
            added_utc: DateTimeOffset.UtcNow
        ));

        log($"ALARM MALWARE: zablokowano i usunięto '{manifest.file_name}' ({manifest.file_sha256[..12]}). Powód: {reason}. Rozgłaszam MALWARE_ALERT...");
        on_malware_detected?.Invoke(suspect_peer_id, manifest.file_sha256, reason);

        var alert_payload = new malware_alert_payload(
            file_sha256: manifest.file_sha256,
            suspect_peer_id: suspect_peer_id,
            detector_reason: reason,
            file_name: manifest.file_name
        );

        var envelope = _node.identity.create_signed_envelope(message_type.MALWARE_ALERT, alert_payload);
        await _node.broadcast_async(envelope, cancellation_token);
    }

    private async Task handle_message_async(peer_connection connection, message_envelope envelope)
    {
        if (envelope.type != message_type.MALWARE_ALERT)
        {
            return;
        }

        var payload = envelope.deserialize_payload<malware_alert_payload>();
        if (payload is null || string.IsNullOrWhiteSpace(payload.file_sha256))
        {
            return;
        }

        bool is_new = blacklist.add(new blacklist_entry(
            file_sha256: payload.file_sha256,
            file_name: payload.file_name,
            reason: payload.detector_reason,
            suspect_peer_id: payload.suspect_peer_id,
            reported_by_peer_id: envelope.sender_id,
            added_utc: DateTimeOffset.UtcNow
        ));

        if (!is_new)
        {
            return;
        }

        Interlocked.Increment(ref _received_alerts_count);
        log($"ODEBRANO MALWARE_ALERT od {envelope.sender_id[..12]}: plik '{payload.file_name}' ({payload.file_sha256[..12]}) dodany do czarnej listy [{payload.detector_reason}].");
        on_malware_alert_received?.Invoke(envelope.sender_id, payload);

        var relay_envelope = _node.identity.create_signed_envelope(message_type.MALWARE_ALERT, payload);
        await _node.broadcast_async(relay_envelope, exclude_peer_id: envelope.sender_id);
    }

    private static void delete_quarantine_file(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch { }
    }

    private void log(string message)
    {
        on_log?.Invoke($"[{DateTime.Now:HH:mm:ss}] [{_node.identity.short_id}] {message}");
    }
}