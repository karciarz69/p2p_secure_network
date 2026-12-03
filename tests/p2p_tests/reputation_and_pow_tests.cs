using p2p_core.crypto;
using p2p_core.network;
using p2p_core.reputation;
using p2p_core.security;
using p2p_core.storage;

namespace p2p_tests;

public class reputation_and_pow_tests
{
    [Fact]
    public void proof_of_work_solves_and_verifies_leading_zero_bits()
    {
        var id = node_identity.generate(pow_difficulty_bits: 12);

        Assert.True(proof_of_work.verify(id.public_key_base64, id.pow_nonce, 12));
        Assert.False(proof_of_work.verify(id.public_key_base64, id.pow_nonce ^ 0x123456789ABCDEFUL, 20));
    }

    [Fact]
    public async Task node_rejects_peer_without_valid_proof_of_work()
    {
        var defender_id = node_identity.generate(pow_difficulty_bits: 14);
        var sybil_id = node_identity.generate(pow_difficulty_bits: 0); // brak PoW (nonce = 0)

        await using var defender = new p2p_node_server(defender_id, "127.0.0.1", 0, pow_difficulty_bits: 14);
        await using var sybil = new p2p_node_server(sybil_id, "127.0.0.1", 0, pow_difficulty_bits: 0);

        await defender.start_async();
        await sybil.start_async();

        await sybil.connect_to_peer_async("127.0.0.1", defender.listen_port);
        await wait_until_async(() => defender.rejected_pow_count > 0);

        Assert.Equal(1, defender.rejected_pow_count);
        Assert.Empty(defender.get_connected_peers());
    }

    [Fact]
    public async Task malware_sender_is_automatically_banned_disconnected_and_blocked_from_reconnecting()
    {
        string temp_dir = create_temp_dir();
        try
        {
            string evil_file = Path.Combine(temp_dir, "faktura.pdf");
            await File.WriteAllBytesAsync(evil_file, [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00]); // MZ w PDF

            var storage_evil = new storage_manager(Path.Combine(temp_dir, "evil"));
            var storage_honest = new storage_manager(Path.Combine(temp_dir, "honest"));

            await using var node_evil = new p2p_node_server(node_identity.generate(10), "127.0.0.1", 0, pow_difficulty_bits: 10);
            await using var node_honest = new p2p_node_server(node_identity.generate(10), "127.0.0.1", 0, pow_difficulty_bits: 10);

            var transfer_evil = new file_transfer_service(node_evil, storage_evil);
            var transfer_honest = new file_transfer_service(node_honest, storage_honest);
            var security_honest = new security_service(node_honest, storage_honest, transfer_honest, scanners: [new local_signature_scanner()]);
            using var rep_honest = new reputation_service(node_honest, transfer_honest, security_honest);

            await node_evil.start_async();
            await node_honest.start_async();
            await node_honest.connect_to_peer_async("127.0.0.1", node_evil.listen_port);

            await wait_until_async(() => node_honest.get_connected_peers().Count == 1);

            var manifest = await transfer_evil.share_file_async(evil_file);
            await wait_until_async(() => storage_honest.find_offer_by_hash_or_prefix(manifest.file_sha256) is not null);

            var scan = await security_honest.download_and_verify_async(manifest.file_sha256);

            Assert.False(scan.is_safe);
            Assert.True(rep_honest.store.is_banned(node_evil.identity.peer_id));
            Assert.Empty(node_honest.get_connected_peers());

            // Próba ponownego połączenia zbanowanego węzła zostaje natychmiast odrzucona
            await node_evil.connect_to_peer_async("127.0.0.1", node_honest.listen_port);
            await wait_until_async(() => node_honest.rejected_banned_count > 0);

            Assert.True(node_honest.rejected_banned_count >= 1);
            Assert.Empty(node_honest.get_connected_peers());
        }
        finally
        {
            cleanup_dir(temp_dir);
        }
    }

    [Fact]
    public async Task transitive_reputation_resists_single_bad_mouthing_and_isolates_confirmed_attacker()
    {
        var store = new reputation_store();
        var slander_result = store.record_peer_opinion("newcomer_evil", "honest_peer", -1.0);
        Assert.False(slander_result.is_banned);
        Assert.True(slander_result.effective_score > store.config.ban_threshold);

        var fast_sync = TimeSpan.FromMilliseconds(200);
        await using var node_evil = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);
        await using var node_trusted = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);
        await using var node_observer = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);

        using var rep_trusted = new reputation_service(node_trusted, sync_interval: fast_sync);
        using var rep_observer = new reputation_service(node_observer, sync_interval: fast_sync);

        await node_evil.start_async();
        await node_trusted.start_async();
        await node_observer.start_async();

        await node_observer.connect_to_peer_async("127.0.0.1", node_trusted.listen_port);
        await node_observer.connect_to_peer_async("127.0.0.1", node_evil.listen_port);
        await wait_until_async(() => node_observer.get_connected_peers().Count == 2);

        for (int i = 0; i < 12; i++)
        {
            rep_observer.store.record_valid_chunk(node_trusted.identity.peer_id);
        }

        rep_trusted.store.record_direct_malware(node_evil.identity.peer_id, "ClamAV: EICAR");
        await rep_trusted.sync_now_async();

        await wait_until_async(() =>
            rep_observer.store.is_banned(node_evil.identity.peer_id) &&
            node_observer.get_connected_peers().Count == 1
        );

        Assert.True(rep_observer.store.is_banned(node_evil.identity.peer_id));
        Assert.Single(node_observer.get_connected_peers());
        Assert.Equal(node_trusted.identity.peer_id, node_observer.get_connected_peers().First().peer_id);
    }

    private static string create_temp_dir()
    {
        string path = Path.Combine(Path.GetTempPath(), $"p2p_rep_{Guid.NewGuid():N}");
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
            if (condition()) return;
            await Task.Delay(50);
        }
    }
}