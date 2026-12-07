using System.Diagnostics;
using System.Text;
using p2p_core.crypto;
using p2p_core.network;
using p2p_core.reputation;
using p2p_core.security;
using p2p_core.storage;

namespace p2p_analytics;

public sealed record pow_benchmark_point(
    int difficulty_bits,
    double avg_ms,
    double avg_attempts
);

public sealed record overhead_benchmark_point(
    string stage_name,
    double time_ms
);

public sealed record isolation_scenario_result(
    int attacker_percent,
    int total_nodes,
    int attacker_count,
    double avg_isolation_ms,
    double max_isolation_ms,
    double isolation_rate_pct,
    double pre_download_block_pct,
    int false_positives
);

public static class benchmark_runner
{
    public static IReadOnlyList<pow_benchmark_point> run_pow_benchmark()
    {
        int[] difficulties = [8, 10, 12, 14, 16, 18, 20];
        var results = new List<pow_benchmark_point>();

        foreach (int bits in difficulties)
        {
            int trials = bits <= 14 ? 5 : (bits <= 18 ? 3 : 2);
            double total_ms = 0;
            double total_attempts = 0;

            for (int t = 0; t < trials; t++)
            {
                var temp_id = node_identity.generate(0);
                var sol = proof_of_work.solve(temp_id.public_key_base64, bits);
                total_ms += sol.elapsed.TotalMilliseconds;
                total_attempts += sol.attempts;
            }

            results.Add(new pow_benchmark_point(
                difficulty_bits: bits,
                avg_ms: total_ms / trials,
                avg_attempts: total_attempts / trials
            ));
        }

        return results;
    }

    public static async Task<IReadOnlyList<overhead_benchmark_point>> run_overhead_benchmark_async(int file_size_mb = 2)
    {
        string temp_dir = Path.Combine(Path.GetTempPath(), $"p2p_bench_ov_{Guid.NewGuid():N}");
        Directory.CreateDirectory(temp_dir);

        try
        {
            string source_file = Path.Combine(temp_dir, "bench_doc.pdf");
            byte[] header = Encoding.ASCII.GetBytes("%PDF-1.7\n% Benchmark payload\n");
            byte[] data = new byte[file_size_mb * 1024 * 1024];
            new Random(123).NextBytes(data);
            Buffer.BlockCopy(header, 0, data, 0, header.Length);
            await File.WriteAllBytesAsync(source_file, data);

            var storage_a = new storage_manager(Path.Combine(temp_dir, "node_a"));
            var storage_b = new storage_manager(Path.Combine(temp_dir, "node_b"));

            await using var node_a = new p2p_node_server(node_identity.generate(0), "127.0.0.1", 0);
            await using var node_b = new p2p_node_server(node_identity.generate(0), "127.0.0.1", 0);

            var transfer_a = new file_transfer_service(node_a, storage_a);
            var transfer_b = new file_transfer_service(node_b, storage_b);
            var local_scanner = new local_signature_scanner();

            await node_a.start_async();
            await node_b.start_async();
            await node_b.connect_to_peer_async("127.0.0.1", node_a.listen_port);
            await wait_until_async(() => node_b.get_connected_peers().Count == 1);

            const int runs = 3;
            double chunking_ms = 0;
            double transfer_ms = 0;
            double magic_ms = 0;
            double scanner_ms = 0;

            var sw = Stopwatch.StartNew();
            var manifest = await transfer_a.share_file_async(source_file);
            sw.Stop();
            chunking_ms = sw.Elapsed.TotalMilliseconds;

            await wait_until_async(() => storage_b.find_offer_by_hash_or_prefix(manifest.file_sha256) is not null);

            for (int i = 0; i < runs; i++)
            {
                sw.Restart();
                var dl = await transfer_b.download_file_async(manifest.file_sha256);
                sw.Stop();
                transfer_ms += sw.Elapsed.TotalMilliseconds;

                string q_path = dl.quarantine_path!;

                sw.Restart();
                await magic_bytes_validator.validate_async(q_path, manifest.file_name);
                sw.Stop();
                magic_ms += sw.Elapsed.TotalMilliseconds;

                sw.Restart();
                await local_scanner.scan_file_async(q_path);
                sw.Stop();
                scanner_ms += sw.Elapsed.TotalMilliseconds;

                if (File.Exists(q_path))
                {
                    File.Delete(q_path);
                }
            }

            double avg_transfer = transfer_ms / runs;
            double avg_magic = magic_ms / runs;
            double avg_scanner = scanner_ms / runs;

            return
            [
                new overhead_benchmark_point("Indeksowanie\nSHA-256", chunking_ms),
                new overhead_benchmark_point("Transfer TCP +\nEd25519 + SHA-256", avg_transfer),
                new overhead_benchmark_point("Walidacja\nMagic Bytes", avg_magic),
                new overhead_benchmark_point("Skaner\nsygnaturowy", avg_scanner),
                new overhead_benchmark_point("Pelny potok\nZero Trust", avg_transfer + avg_magic + avg_scanner)
            ];
        }
        finally
        {
            try { Directory.Delete(temp_dir, recursive: true); } catch { }
        }
    }

    public static async Task<IReadOnlyList<isolation_scenario_result>> run_isolation_scenarios_async()
    {
        int[] percentages = [10, 20, 30];
        var results = new List<isolation_scenario_result>();

        foreach (int pct in percentages)
        {
            var res = await run_single_isolation_scenario_async(total_nodes: 10, attacker_percent: pct);
            results.Add(res);
        }

        return results;
    }

    private static async Task<isolation_scenario_result> run_single_isolation_scenario_async(
        int total_nodes,
        int attacker_percent)
    {
        int attacker_count = Math.Max(1, (int)Math.Round(total_nodes * (attacker_percent / 100.0)));
        int honest_count = total_nodes - attacker_count;

        string temp_dir = Path.Combine(Path.GetTempPath(), $"p2p_sim_{attacker_percent}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(temp_dir);

        var nodes = new List<p2p_node_server>();
        var storages = new List<storage_manager>();
        var transfers = new List<file_transfer_service>();
        var securities = new List<security_service>();
        var reputations = new List<reputation_service>();

        try
        {
            var fast_interval = TimeSpan.FromMilliseconds(250);

            for (int i = 0; i < total_nodes; i++)
            {
                var id = node_identity.generate(pow_difficulty_bits: 8);
                var storage = new storage_manager(Path.Combine(temp_dir, $"n_{i}"));
                var node = new p2p_node_server(id, "127.0.0.1", 0, gossip_interval: fast_interval, pow_difficulty_bits: 8);
                var transfer = new file_transfer_service(node, storage);
                var security = new security_service(node, storage, transfer, scanners: [new local_signature_scanner()]);
                var rep = new reputation_service(node, transfer, security, sync_interval: fast_interval);

                await node.start_async();

                nodes.Add(node);
                storages.Add(storage);
                transfers.Add(transfer);
                securities.Add(security);
                reputations.Add(rep);
            }

            for (int i = 1; i < total_nodes; i++)
            {
                await nodes[i].connect_to_peer_async("127.0.0.1", nodes[0].listen_port);
                if (i > 1)
                {
                    await nodes[i].connect_to_peer_async("127.0.0.1", nodes[i - 1].listen_port);
                }
            }

            await wait_until_async(() => nodes.All(n => n.get_connected_peers().Count >= total_nodes - 2), 6000);

            string clean_pdf = Path.Combine(temp_dir, "clean_warmup.pdf");
            byte[] clean_bytes = new byte[800 * 1024];
            byte[] pdf_hdr = Encoding.ASCII.GetBytes("%PDF-1.7\n% Warmup\n");
            Buffer.BlockCopy(pdf_hdr, 0, clean_bytes, 0, pdf_hdr.Length);
            await File.WriteAllBytesAsync(clean_pdf, clean_bytes);

            var clean_manifest = await transfers[0].share_file_async(clean_pdf);
            await wait_until_async(() =>
                Enumerable.Range(1, honest_count - 1)
                    .All(i => storages[i].find_offer_by_hash_or_prefix(clean_manifest.file_sha256) is not null),
                4000);

            var warmup_tasks = Enumerable.Range(1, honest_count - 1)
                .Select(i => securities[i].download_and_verify_async(clean_manifest.file_sha256));
            await Task.WhenAll(warmup_tasks);

            for (int h = 0; h < honest_count; h++)
            {
                for (int other = 0; other < honest_count; other++)
                {
                    if (h != other)
                    {
                        for (int c = 0; c < 4; c++)
                        {
                            reputations[h].store.record_valid_chunk(nodes[other].identity.peer_id);
                        }
                    }
                }
            }

            var attacker_ids = Enumerable.Range(honest_count, attacker_count)
                .Select(i => nodes[i].identity.peer_id)
                .ToHashSet();

            var ban_times = new System.Collections.Concurrent.ConcurrentDictionary<(int honest_idx, string attacker_id), double>();
            var attack_sw = Stopwatch.StartNew();

            for (int h = 0; h < honest_count; h++)
            {
                int honest_idx = h;
                reputations[h].on_peer_banned += (banned_id, _, _) =>
                {
                    if (attacker_ids.Contains(banned_id))
                    {
                        ban_times.TryAdd((honest_idx, banned_id), attack_sw.Elapsed.TotalMilliseconds);
                    }
                };
            }

            var evil_hashes = new List<string>();
            for (int a = honest_count; a < total_nodes; a++)
            {
                string evil_path = Path.Combine(temp_dir, $"faktura_evil_{a}.pdf");
                byte[] mz = [0x4D, 0x5A, 0x90, 0x00, 0x03, (byte)a, 0x00, 0x00];
                await File.WriteAllBytesAsync(evil_path, mz);
                var m = await transfers[a].share_file_async(evil_path);
                evil_hashes.Add(m.file_sha256);
            }

            await wait_until_async(() =>
                evil_hashes.All(h => storages[0].find_offer_by_hash_or_prefix(h) is not null),
                3000);

            int blocked_pre_download = 0;
            int total_honest_attempts = 0;

            var rnd = new Random(42 + attacker_percent);
            var download_tasks = new List<Task>();

            for (int h = 0; h < honest_count; h++)
            {
                int honest_idx = h;
                int delay_ms = h == 0 ? 0 : rnd.Next(120, 650);

                download_tasks.Add(Task.Run(async () =>
                {
                    await Task.Delay(delay_ms);
                    foreach (string hash in evil_hashes)
                    {
                        Interlocked.Increment(ref total_honest_attempts);
                        var res = await securities[honest_idx].download_and_verify_async(hash);
                        if (res.status == scan_status.BLOCKED_BLACKLIST ||
                            res.status == scan_status.DOWNLOAD_FAILED)
                        {
                            Interlocked.Increment(ref blocked_pre_download);
                        }
                    }
                }));
            }

            await Task.WhenAll(download_tasks);

            int expected_pairs = honest_count * attacker_count;
            await wait_until_async(() => ban_times.Count >= expected_pairs, 4000);

            var honest_ids = Enumerable.Range(0, honest_count)
                .Select(i => nodes[i].identity.peer_id)
                .ToHashSet();

            int false_positives = 0;
            for (int h = 0; h < honest_count; h++)
            {
                false_positives += reputations[h].store.get_banned_peers()
                    .Count(b => honest_ids.Contains(b.peer_id));
            }

            double avg_ms = ban_times.Count > 0 ? ban_times.Values.Average() : 0.0;
            double max_ms = ban_times.Count > 0 ? ban_times.Values.Max() : 0.0;
            double isolation_pct = expected_pairs > 0 ? (100.0 * ban_times.Count / expected_pairs) : 0.0;
            double pre_block_pct = total_honest_attempts > 0 ? (100.0 * blocked_pre_download / total_honest_attempts) : 0.0;

            return new isolation_scenario_result(
                attacker_percent: attacker_percent,
                total_nodes: total_nodes,
                attacker_count: attacker_count,
                avg_isolation_ms: avg_ms,
                max_isolation_ms: max_ms,
                isolation_rate_pct: isolation_pct,
                pre_download_block_pct: pre_block_pct,
                false_positives: false_positives
            );
        }
        finally
        {
            foreach (var r in reputations) r.Dispose();
            foreach (var n in nodes) await n.DisposeAsync();
            try { Directory.Delete(temp_dir, recursive: true); } catch { }
        }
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