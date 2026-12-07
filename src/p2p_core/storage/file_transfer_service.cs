using System.Collections.Concurrent;
using p2p_core.network;
using p2p_core.protocol;

namespace p2p_core.storage;

public sealed class file_transfer_service
{
    private readonly p2p_node_server _node;
    private readonly storage_manager _storage;
    private readonly TimeSpan _chunk_timeout;

    private readonly ConcurrentDictionary<(string peer_id, string file_sha256, int chunk_index), TaskCompletionSource<chunk_data_payload>> _pending_chunks = new();
    private int _rejected_chunks_count;
    private int _blocked_offers_count;

    public bool poison_outgoing_chunks { get; set; }
    public Func<string, bool>? is_hash_blacklisted { get; set; }
    public int rejected_chunks_count => Volatile.Read(ref _rejected_chunks_count);
    public int blocked_offers_count => Volatile.Read(ref _blocked_offers_count);

    public event Action<string>? on_log;
    public event Action<string, string, int>? on_corrupted_chunk_detected;
    public event Action<string, string, int>? on_valid_chunk_received;
    public event Action<string, string, string>? on_offer_blocked_by_blacklist;

    public file_transfer_service(
        p2p_node_server node,
        storage_manager storage,
        TimeSpan? chunk_timeout = null)
    {
        _node = node;
        _storage = storage;
        _chunk_timeout = chunk_timeout ?? TimeSpan.FromSeconds(5);

        _node.on_message_received += handle_message_async;
        _node.on_peer_connected += handle_peer_connected_async;
    }

    public async Task<file_manifest> share_file_async(
        string file_path,
        int chunk_size = file_chunker.default_chunk_size,
        CancellationToken cancellation_token = default)
    {
        var manifest = await _storage.index_and_store_shared_file_async(file_path, chunk_size, cancellation_token);

        var envelope = _node.identity.create_signed_envelope(
            message_type.FILE_OFFER,
            manifest.to_offer_payload()
        );

        await _node.broadcast_async(envelope, cancellation_token);
        log($"Udostępniono plik '{manifest.file_name}' ({manifest.file_size} B, bloków: {manifest.chunk_count}, SHA-256: {manifest.file_sha256[..12]}).");
        return manifest;
    }

    public async Task<download_result> download_file_async(
        string hash_or_prefix,
        CancellationToken cancellation_token = default)
    {
        var offer = _storage.find_offer_by_hash_or_prefix(hash_or_prefix);
        if (offer is null)
        {
            return new download_result(false, null, "Nie znaleziono oferty o podanym skrócie SHA-256.", 0);
        }

        var manifest = offer.manifest;

        if (is_hash_blacklisted?.Invoke(manifest.file_sha256) == true)
        {
            log($"BLOKADA (CZARNA LISTA): odrzucono pobranie '{manifest.file_name}' ({manifest.file_sha256[..12]}) przed transferem.");
            return new download_result(
                false,
                null,
                "Plik znajduje się na czarnej liście (zablokowano przed pobraniem).",
                0,
                manifest,
                offer.provider_peer_ids,
                blocked_by_blacklist: true
            );
        }

        var providers = offer.provider_peer_ids.ToList();
        if (providers.Count == 0)
        {
            return new download_result(false, null, "Brak dostępnych dostawców dla tego pliku.", 0, manifest);
        }

        var bad_providers = new HashSet<string>();
        var used_providers = new HashSet<string>();
        int local_rejected_chunks = 0;
        string part_path = _storage.get_quarantine_part_path(manifest.file_sha256);

        log($"Start pobierania '{manifest.file_name}' ({manifest.chunk_count} bloków) do kwarantanny...");

        try
        {
            await using (var output_stream = new FileStream(
                part_path,
                FileMode.Create,
                FileAccess.Write,
                FileShare.None,
                bufferSize: manifest.chunk_size,
                useAsync: true))
            {
                for (int chunk_index = 0; chunk_index < manifest.chunk_count; chunk_index++)
                {
                    byte[]? verified_chunk = null;
                    string expected_hash = manifest.chunk_hashes[chunk_index];

                    foreach (string provider_id in providers)
                    {
                        if (bad_providers.Contains(provider_id))
                        {
                            continue;
                        }

                        var chunk_payload = await request_chunk_from_peer_async(
                            provider_id,
                            manifest.file_sha256,
                            chunk_index,
                            cancellation_token
                        );

                        if (chunk_payload is null)
                        {
                            log($"Brak odpowiedzi od {provider_id[..12]} dla bloku {chunk_index}. Próbuję kolejnego sąsiada...");
                            continue;
                        }

                        byte[] raw_bytes;
                        try
                        {
                            raw_bytes = Convert.FromBase64String(chunk_payload.data_base64);
                        }
                        catch
                        {
                            register_corrupted_chunk(provider_id, manifest.file_sha256, chunk_index, bad_providers, ref local_rejected_chunks);
                            continue;
                        }

                        string actual_hash = file_chunker.compute_sha256_hex(raw_bytes);
                        if (!string.Equals(actual_hash, expected_hash, StringComparison.OrdinalIgnoreCase))
                        {
                            register_corrupted_chunk(provider_id, manifest.file_sha256, chunk_index, bad_providers, ref local_rejected_chunks);
                            continue;
                        }

                        verified_chunk = raw_bytes;
                        used_providers.Add(provider_id);
                        on_valid_chunk_received?.Invoke(provider_id, manifest.file_sha256, chunk_index);
                        break;
                    }

                    if (verified_chunk is null)
                    {
                        return new download_result(
                            false,
                            null,
                            $"Nie udało się pobrać poprawnego bloku {chunk_index}/{manifest.chunk_count - 1}.",
                            local_rejected_chunks,
                            manifest,
                            used_providers.ToList()
                        );
                    }

                    await output_stream.WriteAsync(verified_chunk, cancellation_token);
                }
            }

            string assembled_hash = await file_chunker.compute_file_sha256_async(part_path, cancellation_token);
            if (!string.Equals(assembled_hash, manifest.file_sha256, StringComparison.OrdinalIgnoreCase))
            {
                delete_if_exists(part_path);
                return new download_result(
                    false,
                    null,
                    "Niezgodność końcowego skrótu SHA-256 złożonego pliku.",
                    local_rejected_chunks,
                    manifest,
                    used_providers.ToList()
                );
            }

            string final_quarantine_path = _storage.get_quarantine_final_path(manifest.file_sha256, manifest.file_name);
            File.Move(part_path, final_quarantine_path, overwrite: true);

            log($"Zakończono pobieranie '{manifest.file_name}'. Plik umieszczony w kwarantannie: {Path.GetFileName(final_quarantine_path)}");
            return new download_result(true, final_quarantine_path, null, local_rejected_chunks, manifest, used_providers.ToList());
        }
        catch (Exception ex)
        {
            delete_if_exists(part_path);
            return new download_result(false, null, ex.Message, local_rejected_chunks, manifest, used_providers.ToList());
        }
        finally
        {
            if (File.Exists(part_path))
            {
                delete_if_exists(part_path);
            }
        }
    }

    private void register_corrupted_chunk(
        string provider_id,
        string file_sha256,
        int chunk_index,
        HashSet<string> bad_providers,
        ref int local_rejected_chunks)
    {
        Interlocked.Increment(ref _rejected_chunks_count);
        local_rejected_chunks++;
        bad_providers.Add(provider_id);

        log($"ALARM INTEGRALNOŚCI: odrzucono uszkodzony blok #{chunk_index} od {provider_id[..12]} (niezgodny SHA-256). Ponawiam z innego węzła.");
        on_corrupted_chunk_detected?.Invoke(provider_id, file_sha256, chunk_index);
    }

    private async Task<chunk_data_payload?> request_chunk_from_peer_async(
        string peer_id,
        string file_sha256,
        int chunk_index,
        CancellationToken cancellation_token)
    {
        var key = (peer_id, file_sha256, chunk_index);
        var tcs = new TaskCompletionSource<chunk_data_payload>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending_chunks[key] = tcs;

        try
        {
            var req_envelope = _node.identity.create_signed_envelope(
                message_type.CHUNK_REQ,
                new chunk_req_payload(file_sha256, chunk_index)
            );

            bool sent = await _node.send_to_peer_async(peer_id, req_envelope, cancellation_token);
            if (!sent)
            {
                return null;
            }

            return await tcs.Task.WaitAsync(_chunk_timeout, cancellation_token);
        }
        catch (TimeoutException)
        {
            return null;
        }
        finally
        {
            _pending_chunks.TryRemove(key, out _);
        }
    }

    private async Task handle_peer_connected_async(peer_connection connection)
    {
        foreach (var manifest in _storage.get_shared_files())
        {
            var offer_envelope = _node.identity.create_signed_envelope(
                message_type.FILE_OFFER,
                manifest.to_offer_payload()
            );

            try
            {
                await connection.send_async(offer_envelope);
            }
            catch { }
        }
    }

    private async Task handle_message_async(peer_connection connection, message_envelope envelope)
    {
        switch (envelope.type)
        {
            case message_type.FILE_OFFER:
                handle_file_offer(envelope);
                break;

            case message_type.CHUNK_REQ:
                await handle_chunk_req_async(connection, envelope);
                break;

            case message_type.CHUNK_DATA:
                handle_chunk_data(envelope);
                break;
        }
    }

    private void handle_file_offer(message_envelope envelope)
    {
        var payload = envelope.deserialize_payload<file_offer_payload>();
        if (payload is null || payload.chunk_hashes.Count == 0 || string.IsNullOrWhiteSpace(payload.file_sha256))
        {
            return;
        }

        if (is_hash_blacklisted?.Invoke(payload.file_sha256) == true)
        {
            Interlocked.Increment(ref _blocked_offers_count);
            log($"BLOKADA OFERTY: odrzucono FILE_OFFER '{payload.file_name}' ({payload.file_sha256[..12]}) od {envelope.sender_id[..12]} – hash na czarnej liście.");
	    on_offer_blocked_by_blacklist?.Invoke(envelope.sender_id, payload.file_sha256, payload.file_name);
            return;
        }

        var manifest = file_manifest.from_offer_payload(payload);
        _storage.register_remote_offer(envelope.sender_id, manifest);
        log($"Odebrano ofertę pliku '{manifest.file_name}' ({manifest.file_size} B, SHA-256: {manifest.file_sha256[..12]}) od {envelope.sender_id[..12]}.");
    }

    private async Task handle_chunk_req_async(peer_connection connection, message_envelope envelope)
    {
        var req = envelope.deserialize_payload<chunk_req_payload>();
        if (req is null)
        {
            return;
        }

        if (!_storage.try_get_shared_file(req.file_sha256, out var manifest) || manifest is null)
        {
            return;
        }

        if (req.chunk_index < 0 || req.chunk_index >= manifest.chunk_count)
        {
            return;
        }

        byte[] chunk_bytes = await file_chunker.read_chunk_async(manifest, req.chunk_index);

        if (poison_outgoing_chunks && req.chunk_index == 0 && chunk_bytes.Length > 0)
        {
            chunk_bytes[0] ^= 0xFF;
            log($"[TRYB AGRESORA] Zatruto bajt 0 w bloku #{req.chunk_index} pliku '{manifest.file_name}' dla {envelope.sender_id[..12]}.");
        }

        var data_payload = new chunk_data_payload(
            file_sha256: manifest.file_sha256,
            chunk_index: req.chunk_index,
            data_base64: Convert.ToBase64String(chunk_bytes),
            chunk_sha256: file_chunker.compute_sha256_hex(chunk_bytes)
        );

        var response = _node.identity.create_signed_envelope(message_type.CHUNK_DATA, data_payload);
        await connection.send_async(response);
    }

    private void handle_chunk_data(message_envelope envelope)
    {
        var payload = envelope.deserialize_payload<chunk_data_payload>();
        if (payload is null)
        {
            return;
        }

        var key = (envelope.sender_id, payload.file_sha256, payload.chunk_index);
        if (_pending_chunks.TryGetValue(key, out var tcs))
        {
            tcs.TrySetResult(payload);
        }
    }

    private static void delete_if_exists(string path)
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