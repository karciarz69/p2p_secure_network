using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using p2p_core.crypto;
using p2p_core.network;
using p2p_core.security;
using p2p_core.storage;

namespace p2p_tests;

public class security_tests
{
    [Fact]
    public async Task magic_bytes_blocks_disguised_executables_and_allows_real_pdf()
    {
        string temp_dir = create_temp_dir();
        try
        {
            string fake_pdf_mz = Path.Combine(temp_dir, "faktura.pdf");
            await File.WriteAllBytesAsync(fake_pdf_mz, [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00]);

            string fake_txt_elf = Path.Combine(temp_dir, "notatka.txt");
            await File.WriteAllBytesAsync(fake_txt_elf, [0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01]);

            string double_ext = Path.Combine(temp_dir, "faktura.pdf.exe");
            await File.WriteAllBytesAsync(double_ext, Encoding.ASCII.GetBytes("%PDF-1.7 fake"));

            string valid_pdf = Path.Combine(temp_dir, "raport.pdf");
            await File.WriteAllBytesAsync(valid_pdf, Encoding.ASCII.GetBytes("%PDF-1.7\n%ok"));

            var res_mz = await magic_bytes_validator.validate_async(fake_pdf_mz, "faktura.pdf");
            var res_elf = await magic_bytes_validator.validate_async(fake_txt_elf, "notatka.txt");
            var res_exe = await magic_bytes_validator.validate_async(double_ext, "faktura.pdf.exe");
            var res_ok = await magic_bytes_validator.validate_async(valid_pdf, "raport.pdf");

            Assert.False(res_mz.is_valid);
            Assert.False(res_elf.is_valid);
            Assert.False(res_exe.is_valid);
            Assert.True(res_ok.is_valid);
        }
        finally
        {
            cleanup_dir(temp_dir);
        }
    }

    [Fact]
    public async Task clamav_scanner_speaks_instream_tcp_protocol()
    {
        string temp_dir = create_temp_dir();
        using var mock_clamd = new TcpListener(IPAddress.Loopback, 0);
        mock_clamd.Start();
        int port = ((IPEndPoint)mock_clamd.LocalEndpoint).Port;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var server_task = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await mock_clamd.AcceptTcpClientAsync(cts.Token); }
                catch { break; }

                using (client)
                await using (var stream = client.GetStream())
                {
                    byte[] cmd_buf = new byte[10]; // "zINSTREAM\0"
                    await stream.ReadExactlyAsync(cmd_buf, cts.Token);
                    Assert.Equal("zINSTREAM\0", Encoding.ASCII.GetString(cmd_buf));

                    using var received = new MemoryStream();
                    byte[] len_buf = new byte[4];
                    while (true)
                    {
                        await stream.ReadExactlyAsync(len_buf, cts.Token);
                        uint len = BinaryPrimitives.ReadUInt32BigEndian(len_buf);
                        if (len == 0) break;

                        byte[] chunk = new byte[len];
                        await stream.ReadExactlyAsync(chunk, cts.Token);
                        received.Write(chunk, 0, chunk.Length);
                    }

                    string text = Encoding.ASCII.GetString(received.ToArray());
                    string reply = text.Contains("SIMULATED_VIRUS")
                        ? "stream: Win.Test.EICAR_HDB-1 FOUND\0"
                        : "stream: OK\0";

                    await stream.WriteAsync(Encoding.ASCII.GetBytes(reply), cts.Token);
                }
            }
        }, cts.Token);

        try
        {
            string infected_file = Path.Combine(temp_dir, "sample.txt");
            await File.WriteAllTextAsync(infected_file, "payload SIMULATED_VIRUS end");

            string clean_file = Path.Combine(temp_dir, "clean.txt");
            await File.WriteAllTextAsync(clean_file, "totally harmless content");

            var scanner = new clamav_scanner("127.0.0.1", port);

            var infected_verdict = await scanner.scan_file_async(infected_file);
            var clean_verdict = await scanner.scan_file_async(clean_file);

            Assert.True(infected_verdict.scanner_available);
            Assert.True(infected_verdict.is_infected);
            Assert.Equal("Win.Test.EICAR_HDB-1", infected_verdict.threat_name);

            Assert.True(clean_verdict.scanner_available);
            Assert.False(clean_verdict.is_infected);
        }
        finally
        {
            cts.Cancel();
            mock_clamd.Stop();
            await server_task;
            cleanup_dir(temp_dir);
        }
    }

    [Fact]
    public async Task malware_detection_deletes_quarantine_and_broadcasts_alert_to_block_other_nodes()
    {
        string temp_dir = create_temp_dir();
        try
        {
            string evil_file = Path.Combine(temp_dir, "bonus.txt");
            await File.WriteAllTextAsync(evil_file, $"Naglowek {local_signature_scanner.safe_test_malware_marker} stopka");

            var storage_evil = new storage_manager(Path.Combine(temp_dir, "evil"));
            var storage_a = new storage_manager(Path.Combine(temp_dir, "node_a"));
            var storage_b = new storage_manager(Path.Combine(temp_dir, "node_b"));

            await using var node_evil = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);
            await using var node_a = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);
            await using var node_b = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);

            var transfer_evil = new file_transfer_service(node_evil, storage_evil);
            var transfer_a = new file_transfer_service(node_a, storage_a);
            var transfer_b = new file_transfer_service(node_b, storage_b);

            var sec_a = new security_service(node_a, storage_a, transfer_a, scanners: [new local_signature_scanner()]);
            var sec_b = new security_service(node_b, storage_b, transfer_b, scanners: [new local_signature_scanner()]);

            await node_evil.start_async();
            await node_a.start_async();
            await node_b.start_async();

            await node_a.connect_to_peer_async("127.0.0.1", node_evil.listen_port);
            await node_b.connect_to_peer_async("127.0.0.1", node_evil.listen_port);
            await node_b.connect_to_peer_async("127.0.0.1", node_a.listen_port);

            await wait_until_async(() =>
                node_a.get_connected_peers().Count == 2 &&
                node_b.get_connected_peers().Count == 2
            );

            var manifest = await transfer_evil.share_file_async(evil_file);
            await wait_until_async(() =>
                storage_a.find_offer_by_hash_or_prefix(manifest.file_sha256) is not null &&
                storage_b.find_offer_by_hash_or_prefix(manifest.file_sha256) is not null
            );

            var result_a = await sec_a.download_and_verify_async(manifest.file_sha256);

            Assert.False(result_a.is_safe);
            Assert.Equal(scan_status.BLOCKED_ANTIVIRUS, result_a.status);
            Assert.Empty(storage_a.get_quarantined_files());
            Assert.Empty(storage_a.get_verified_files());
            Assert.True(sec_a.blacklist.contains(manifest.file_sha256));

            await wait_until_async(() => sec_b.blacklist.contains(manifest.file_sha256));
            Assert.True(sec_b.blacklist.contains(manifest.file_sha256));

            var result_b = await sec_b.download_and_verify_async(manifest.file_sha256);
            Assert.False(result_b.is_safe);
            Assert.Equal(scan_status.BLOCKED_BLACKLIST, result_b.status);
        }
        finally
        {
            cleanup_dir(temp_dir);
        }
    }

    [Fact]
    public async Task clean_file_passes_pipeline_and_moves_to_verified()
    {
        string temp_dir = create_temp_dir();
        try
        {
            string clean_pdf = Path.Combine(temp_dir, "praca.pdf");
            await File.WriteAllBytesAsync(clean_pdf, Encoding.ASCII.GetBytes("%PDF-1.7\nCzysty dokument testowy."));

            var storage_a = new storage_manager(Path.Combine(temp_dir, "node_a"));
            var storage_b = new storage_manager(Path.Combine(temp_dir, "node_b"));

            await using var node_a = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);
            await using var node_b = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);

            var transfer_a = new file_transfer_service(node_a, storage_a);
            var transfer_b = new file_transfer_service(node_b, storage_b);
            var sec_b = new security_service(node_b, storage_b, transfer_b, scanners: [new local_signature_scanner()]);

            await node_a.start_async();
            await node_b.start_async();
            await node_b.connect_to_peer_async("127.0.0.1", node_a.listen_port);
            await wait_until_async(() => node_b.get_connected_peers().Count == 1);

            var manifest = await transfer_a.share_file_async(clean_pdf);
            await wait_until_async(() => storage_b.find_offer_by_hash_or_prefix(manifest.file_sha256) is not null);

            var result = await sec_b.download_and_verify_async(manifest.file_sha256);

            Assert.True(result.is_safe);
            Assert.Equal(scan_status.CLEAN, result.status);
            Assert.NotNull(result.verified_path);
            Assert.True(File.Exists(result.verified_path));
            Assert.Empty(storage_b.get_quarantined_files());
            Assert.Single(storage_b.get_verified_files());
        }
        finally
        {
            cleanup_dir(temp_dir);
        }
    }

    private static string create_temp_dir()
    {
        string path = Path.Combine(Path.GetTempPath(), $"p2p_sec_{Guid.NewGuid():N}");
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