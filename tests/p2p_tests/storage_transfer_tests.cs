using p2p_core.crypto;
using p2p_core.network;
using p2p_core.storage;

namespace p2p_tests;

public class storage_transfer_tests
{
    [Fact]
    public async Task file_chunker_splits_multi_chunk_file_and_verifies_hashes()
    {
        string temp_dir = create_temp_dir();
        try
        {
            string file_path = Path.Combine(temp_dir, "sample_600kb.bin");
            byte[] content = create_deterministic_bytes(600 * 1024); // 3 bloki: 256 KB + 256 KB + 88 KB
            await File.WriteAllBytesAsync(file_path, content);

            var manifest = await file_chunker.create_manifest_async(file_path);

            Assert.Equal(3, manifest.chunk_count);
            Assert.Equal(content.Length, manifest.file_size);
            Assert.Equal(file_chunker.compute_sha256_hex(content), manifest.file_sha256);

            byte[] chunk_2 = await file_chunker.read_chunk_async(manifest, 2);
            Assert.Equal(88 * 1024, chunk_2.Length);
            Assert.Equal(manifest.chunk_hashes[2], file_chunker.compute_sha256_hex(chunk_2));
        }
        finally
        {
            cleanup_dir(temp_dir);
        }
    }

    [Fact]
    public async Task node_downloads_file_in_chunks_to_quarantine_only()
    {
        string temp_dir = create_temp_dir();
        try
        {
            string source_file = Path.Combine(temp_dir, "dokument.bin");
            byte[] payload = create_deterministic_bytes(600 * 1024);
            await File.WriteAllBytesAsync(source_file, payload);

            var storage_a = new storage_manager(Path.Combine(temp_dir, "node_a"));
            var storage_b = new storage_manager(Path.Combine(temp_dir, "node_b"));

            await using var node_a = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);
            await using var node_b = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);

            var transfer_a = new file_transfer_service(node_a, storage_a);
            var transfer_b = new file_transfer_service(node_b, storage_b);

            await node_a.start_async();
            await node_b.start_async();
            await node_b.connect_to_peer_async("127.0.0.1", node_a.listen_port);

            await wait_until_async(() => node_b.get_connected_peers().Count == 1);

            var manifest = await transfer_a.share_file_async(source_file);
            await wait_until_async(() => storage_b.find_offer_by_hash_or_prefix(manifest.file_sha256) is not null);

            var result = await transfer_b.download_file_async(manifest.file_sha256);

            Assert.True(result.success);
            Assert.NotNull(result.quarantine_path);
            Assert.True(File.Exists(result.quarantine_path));
            Assert.Equal(manifest.file_sha256, await file_chunker.compute_file_sha256_async(result.quarantine_path!));
            Assert.Empty(storage_b.get_shared_files());
            Assert.Empty(Directory.GetFiles(storage_b.verified_directory));
        }
        finally
        {
            cleanup_dir(temp_dir);
        }
    }

    [Fact]
    public async Task corrupted_chunk_is_rejected_and_retried_from_honest_peer()
    {
        string temp_dir = create_temp_dir();
        try
        {
            string source_file = Path.Combine(temp_dir, "archiwum.bin");
            byte[] payload = create_deterministic_bytes(550 * 1024);
            await File.WriteAllBytesAsync(source_file, payload);

            var storage_evil = new storage_manager(Path.Combine(temp_dir, "evil"));
            var storage_honest = new storage_manager(Path.Combine(temp_dir, "honest"));
            var storage_client = new storage_manager(Path.Combine(temp_dir, "client"));

            await using var node_evil = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);
            await using var node_honest = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);
            await using var node_client = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);

            var transfer_evil = new file_transfer_service(node_evil, storage_evil) { poison_outgoing_chunks = true };
            var transfer_honest = new file_transfer_service(node_honest, storage_honest);
            var transfer_client = new file_transfer_service(node_client, storage_client);

            var caught_suspects = new List<string>();
            transfer_client.on_corrupted_chunk_detected += (peer_id, _, _) => caught_suspects.Add(peer_id);

            await node_evil.start_async();
            await node_honest.start_async();
            await node_client.start_async();

            // Klient najpierw otrzymuje ofertę od agresora, a potem od uczciwego węzła
            await node_client.connect_to_peer_async("127.0.0.1", node_evil.listen_port);
            await wait_until_async(() => node_client.get_connected_peers().Count == 1);

            var manifest = await transfer_evil.share_file_async(source_file);
            await wait_until_async(() => storage_client.find_offer_by_hash_or_prefix(manifest.file_sha256) is not null);

            await node_client.connect_to_peer_async("127.0.0.1", node_honest.listen_port);
            await wait_until_async(() => node_client.get_connected_peers().Count == 2);

            await transfer_honest.share_file_async(source_file);
            await wait_until_async(() =>
                storage_client.find_offer_by_hash_or_prefix(manifest.file_sha256)?.provider_peer_ids.Count == 2
            );

            var result = await transfer_client.download_file_async(manifest.file_sha256);

            Assert.True(result.success);
            Assert.Equal(1, result.rejected_chunks);
            Assert.Equal(1, transfer_client.rejected_chunks_count);
            Assert.Contains(node_evil.identity.peer_id, caught_suspects);
            Assert.Equal(manifest.file_sha256, await file_chunker.compute_file_sha256_async(result.quarantine_path!));
        }
        finally
        {
            cleanup_dir(temp_dir);
        }
    }

    private static byte[] create_deterministic_bytes(int size)
    {
        byte[] data = new byte[size];
        new Random(42).NextBytes(data);
        return data;
    }

    private static string create_temp_dir()
    {
        string path = Path.Combine(Path.GetTempPath(), $"p2p_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void cleanup_dir(string path)
    {
        try { Directory.Delete(path, recursive: true); } catch { }
    }

    private static async Task wait_until_async(Func<bool> condition, int timeout_ms = 5000)
    {
        var deadline = DateTimeOffset.UtcNow.AddMilliseconds(timeout_ms);
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (condition())
            {
                return;
            }
            await Task.Delay(50);
        }
    }
}