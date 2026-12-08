using System.Text;
using p2p_core.crypto;
using p2p_core.network;
using p2p_core.reputation;
using p2p_core.security;
using p2p_core.storage;
using p2p_core.telemetry;

string host = "127.0.0.1";
int port = 5001;
string? bootstrap = null;
string? data_dir = null;
string? log_dir = null;
string? node_name = null;
string clamav_host = "127.0.0.1";
int clamav_port = 3310;
int pow_bits = 12;
int attack_delay_sec = 15;
bool require_clamav = false;
bool poison_mode = false;
bool malicious_mode = false;
bool auto_mode = false;
bool headless_mode = false;

for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--host" && i + 1 < args.Length)
    {
        host = args[++i];
    }
    else if (args[i] == "--port" && i + 1 < args.Length && int.TryParse(args[i + 1], out int parsed_port))
    {
        port = parsed_port;
        i++;
    }
    else if (args[i] == "--bootstrap" && i + 1 < args.Length)
    {
        bootstrap = args[++i];
    }
    else if (args[i] == "--data-dir" && i + 1 < args.Length)
    {
        data_dir = args[++i];
    }
    else if (args[i] == "--log-dir" && i + 1 < args.Length)
    {
        log_dir = args[++i];
    }
    else if (args[i] == "--name" && i + 1 < args.Length)
    {
        node_name = args[++i];
    }
    else if (args[i] == "--pow-bits" && i + 1 < args.Length && int.TryParse(args[i + 1], out int parsed_pow))
    {
        pow_bits = parsed_pow;
        i++;
    }
    else if (args[i] == "--attack-delay" && i + 1 < args.Length && int.TryParse(args[i + 1], out int parsed_delay))
    {
        attack_delay_sec = parsed_delay;
        i++;
    }
    else if (args[i] == "--clamav" && i + 1 < args.Length)
    {
        var clam_parts = args[++i].Split(':');
        if (clam_parts.Length == 2 && int.TryParse(clam_parts[1], out int parsed_clam_port))
        {
            clamav_host = clam_parts[0];
            clamav_port = parsed_clam_port;
        }
    }
    else if (args[i] == "--require-clamav")
    {
        require_clamav = true;
    }
    else if (args[i] == "--poison")
    {
        poison_mode = true;
    }
    else if (args[i] == "--malicious")
    {
        malicious_mode = true;
        auto_mode = true;
    }
    else if (args[i] == "--auto")
    {
        auto_mode = true;
    }
    else if (args[i] == "--headless")
    {
        headless_mode = true;
    }
}

node_name ??= $"node_{port}";
data_dir ??= Path.Combine(Environment.CurrentDirectory, $"node_data_{node_name}");
string role = malicious_mode ? "malicious" : "honest";

using var app_cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    app_cts.Cancel();
};
AppDomain.CurrentDomain.ProcessExit += (_, _) => app_cts.Cancel();

Console.WriteLine($"[{node_name}] Generowanie tożsamości Ed25519 + Proof-of-Work ({pow_bits} bitów)...");
var identity = node_identity.generate(pow_bits);
Console.WriteLine($"[{node_name}] Tożsamość {identity.short_id} gotowa w {identity.pow_solve_time.TotalMilliseconds:F1} ms (nonce={identity.pow_nonce}).");

using var csv_logger = new csv_event_logger(log_dir, node_name, identity.peer_id, role);
csv_logger.log_event("NODE_START", value: identity.pow_solve_time.TotalMilliseconds, details: $"pow_bits={pow_bits};host={host}:{port}");

var storage = new storage_manager(data_dir);
await using var node = new p2p_node_server(identity, host, port, pow_difficulty_bits: pow_bits);
var transfer = new file_transfer_service(node, storage)
{
    poison_outgoing_chunks = poison_mode
};

var scanners = new imalware_scanner[]
{
    new clamav_scanner(clamav_host, clamav_port),
    new local_signature_scanner()
};

var security = new security_service(
    node,
    storage,
    transfer,
    scanners: scanners,
    require_all_scanners: require_clamav
);

using var reputation = new reputation_service(node, transfer, security);

node.on_log += Console.WriteLine;
transfer.on_log += Console.WriteLine;
security.on_log += Console.WriteLine;
reputation.on_log += Console.WriteLine;

transfer.on_corrupted_chunk_detected += (peer_id, hash, idx) =>
    csv_logger.log_event("CORRUPTED_CHUNK", peer_id, hash, idx, "SHA-256 mismatch");

transfer.on_offer_blocked_by_blacklist += (peer_id, hash, file_name) =>
    csv_logger.log_event("OFFER_BLOCKED_BLACKLIST", peer_id, hash, 1, file_name);

security.on_malware_detected += (suspect_id, hash, reason) =>
    csv_logger.log_event("MALWARE_DETECTED", suspect_id, hash, 1, reason);

security.on_malware_alert_received += (reporter_id, alert) =>
    csv_logger.log_event("MALWARE_ALERT_RECEIVED", alert.suspect_peer_id, alert.file_sha256, 1, $"from={reporter_id[..12]};{alert.detector_reason}");

reputation.on_peer_banned += (peer_id, score, reason) =>
    csv_logger.log_event("PEER_BANNED", peer_id, value: score, details: reason);

await node.start_async(app_cts.Token);

if (!string.IsNullOrWhiteSpace(bootstrap))
{
    var parts = bootstrap.Split(':');
    if (parts.Length == 2 && int.TryParse(parts[1], out int bootstrap_port))
    {
        for (int attempt = 1; attempt <= 10 && !app_cts.IsCancellationRequested; attempt++)
        {
            if (await node.connect_to_peer_async(parts[0], bootstrap_port, app_cts.Token))
            {
                break;
            }
            await Task.Delay(1500, app_cts.Token);
        }
    }
}

Task? auto_task = null;
if (auto_mode)
{
    auto_task = Task.Run(() => run_auto_behavior_async(app_cts.Token), app_cts.Token);
}

if (headless_mode || Console.IsInputRedirected)
{
    Console.WriteLine($"[{node_name}] Tryb headless aktywny (rola: {role}). Oczekiwanie na sygnał zakończenia...");
    try
    {
        await Task.Delay(Timeout.Infinite, app_cts.Token);
    }
    catch (OperationCanceledException) { }
}
else
{
    await run_interactive_cli_async();
}

app_cts.Cancel();
if (auto_task is not null)
{
    try { await auto_task; } catch { }
}

async Task run_auto_behavior_async(CancellationToken ct)
{
    try
    {
        if (malicious_mode)
        {
            Console.WriteLine($"[{node_name}] [TRYB AGRESORA] Oczekiwanie {attack_delay_sec}s na zbudowanie topologii sieci...");
            await Task.Delay(TimeSpan.FromSeconds(attack_delay_sec), ct);

            string samples_dir = Path.Combine(storage.root_directory, "attack_samples");
            Directory.CreateDirectory(samples_dir);

            string eicar = string.Concat(
                "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
                "EICAR-STANDARD-",
                "ANTIVIRUS-TEST-FILE!$H+H*"
            );
            string eicar_path = Path.Combine(samples_dir, $"bonus_{node_name}.txt");
            await File.WriteAllTextAsync(eicar_path, eicar, Encoding.ASCII, ct);

            string fake_pdf_path = Path.Combine(samples_dir, $"faktura_{node_name}.pdf");
            byte[] mz_payload = [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, .. Encoding.ASCII.GetBytes(node_name)];
            await File.WriteAllBytesAsync(fake_pdf_path, mz_payload, ct);

            var m1 = await transfer.share_file_async(eicar_path, cancellation_token: ct);
            csv_logger.log_event("ATTACK_SENT", file_sha256: m1.file_sha256, details: $"EICAR:{m1.file_name}");

            await Task.Delay(TimeSpan.FromSeconds(4), ct);

            var m2 = await transfer.share_file_async(fake_pdf_path, cancellation_token: ct);
            csv_logger.log_event("ATTACK_SENT", file_sha256: m2.file_sha256, details: $"FAKE_PDF_MZ:{m2.file_name}");
        }
        else
        {
            await Task.Delay(TimeSpan.FromSeconds(5), ct);

            string clean_dir = Path.Combine(storage.root_directory, "clean_samples");
            Directory.CreateDirectory(clean_dir);
            string clean_pdf = Path.Combine(clean_dir, $"raport_{node_name}.pdf");
            await File.WriteAllBytesAsync(
                clean_pdf,
                Encoding.ASCII.GetBytes($"%PDF-1.7\n% Czysty dokument z wezla {node_name}\n" + new string('A', 32 * 1024)),
                ct
            );

            await transfer.share_file_async(clean_pdf, cancellation_token: ct);

            var processed_hashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rnd = new Random(node_name.GetHashCode());

            await Task.Delay(rnd.Next(500, 2500), ct);

            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
            while (await timer.WaitForNextTickAsync(ct))
            {
                var offers = storage.get_network_offers();
                foreach (var offer in offers)
                {
                    if (!processed_hashes.Add(offer.manifest.file_sha256))
                    {
                        continue;
                    }

                    var sw = System.Diagnostics.Stopwatch.StartNew();
                    var result = await security.download_and_verify_async(offer.manifest.file_sha256, ct);
                    sw.Stop();

                    csv_logger.log_event(
                        event_type: $"DOWNLOAD_{result.status}",
                        target_peer_id: offer.provider_peer_ids.FirstOrDefault() ?? "",
                        file_sha256: offer.manifest.file_sha256,
                        value: sw.Elapsed.TotalMilliseconds,
                        details: $"{offer.manifest.file_name} | {result.reason}"
                    );
                }
            }
        }
    }
    catch (OperationCanceledException) { }
    catch (Exception ex)
    {
        Console.WriteLine($"[{node_name}] Błąd pętli auto: {ex.Message}");
    }
}

async Task run_interactive_cli_async()
{
    Console.WriteLine("Komendy: peers | known | id | connect <host:port> | share <sciezka> | offers | download <hash> | quarantine | verified | blacklist | rep | banned | exit");

    while (!app_cts.IsCancellationRequested)
    {
        string? line = Console.ReadLine();
        if (line is null)
        {
            break;
        }

        string cmd = line.Trim();
        if (cmd == "exit")
        {
            break;
        }
        else if (cmd == "id")
        {
            Console.WriteLine($"Peer ID:   {identity.peer_id}");
            Console.WriteLine($"Adres:     {node.advertise_host}:{node.listen_port}");
            Console.WriteLine($"PoW:       {identity.pow_difficulty_bits} bitów | nonce={identity.pow_nonce}");
            Console.WriteLine($"Katalog:   {storage.root_directory}");
        }
        else if (cmd == "peers")
        {
            var peers = node.get_connected_peers();
            Console.WriteLine($"Aktywni sąsiedzi ({peers.Count}):");
            foreach (var peer in peers)
            {
                double score = reputation.store.get_effective_score(peer.peer_id);
                Console.WriteLine($"  - {peer.peer_id[..12]} @ {peer.host}:{peer.port} | reputacja: {score:F2}");
            }
        }
        else if (cmd == "known")
        {
            var known = node.get_known_peers();
            Console.WriteLine($"Znane węzły ({known.Count}):");
            foreach (var peer in known)
            {
                Console.WriteLine($"  - {peer.peer_id[..12]} @ {peer.host}:{peer.port}");
            }
        }
        else if (cmd.StartsWith("connect "))
        {
            var target = cmd["connect ".Length..].Split(':');
            if (target.Length == 2 && int.TryParse(target[1], out int target_port))
            {
                await node.connect_to_peer_async(target[0], target_port);
            }
            else
            {
                Console.WriteLine("Użycie: connect 127.0.0.1:5001");
            }
        }
        else if (cmd.StartsWith("share "))
        {
            string path = cmd["share ".Length..].Trim().Trim('"');
            try
            {
                await transfer.share_file_async(path);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Błąd udostępniania: {ex.Message}");
            }
        }
        else if (cmd == "offers")
        {
            var offers = storage.get_network_offers();
            Console.WriteLine($"Dostępne oferty w sieci ({offers.Count}):");
            foreach (var offer in offers)
            {
                string providers_text = string.Join(", ", offer.provider_peer_ids.Select(p => p[..12]));
                Console.WriteLine($"  - [{offer.manifest.file_sha256[..12]}] {offer.manifest.file_name} ({offer.manifest.file_size} B, bloków: {offer.manifest.chunk_count}) | dostawcy: {providers_text}");
            }
        }
        else if (cmd.StartsWith("download "))
        {
            string hash = cmd["download ".Length..].Trim();
            var result = await security.download_and_verify_async(hash);
            if (result.is_safe)
            {
                Console.WriteLine($"ZWERYFIKOWANO -> {result.verified_path} (odrzucone uszkodzone bloki: {result.rejected_chunks})");
            }
            else
            {
                Console.WriteLine($"ZABLOKOWANO [{result.status}]: {result.reason}");
            }
        }
        else if (cmd == "quarantine")
        {
            var files = storage.get_quarantined_files();
            Console.WriteLine($"Pliki w kwarantannie ({files.Count}):");
            foreach (var file in files)
            {
                Console.WriteLine($"  - {file}");
            }
        }
        else if (cmd == "verified")
        {
            var files = storage.get_verified_files();
            Console.WriteLine($"Pliki zweryfikowane ({files.Count}):");
            foreach (var file in files)
            {
                Console.WriteLine($"  - {file}");
            }
        }
        else if (cmd == "blacklist")
        {
            var entries = security.blacklist.get_all();
            Console.WriteLine($"Czarna lista SHA-256 ({entries.Count}):");
            foreach (var entry in entries)
            {
                string suspect = entry.suspect_peer_id.Length >= 12 ? entry.suspect_peer_id[..12] : entry.suspect_peer_id;
                Console.WriteLine($"  - [{entry.file_sha256[..12]}] {entry.file_name} | podejrzany: {suspect} | powód: {entry.reason}");
            }
        }
        else if (cmd == "rep" || cmd == "reputation")
        {
            var snapshots = reputation.store.get_all_snapshots();
            Console.WriteLine($"Reputacja węzłów ({snapshots.Count}):");
            foreach (var s in snapshots)
            {
                string status = s.is_banned ? $"BANNED ({s.ban_reason})" : "OK";
                Console.WriteLine($"  - {s.peer_id[..12]} | łączna: {s.effective_score,5:F2} | bezpośrednia: {s.direct_score,5:F2} | opinie: {s.opinions_count} | {status}");
            }
        }
        else if (cmd == "banned")
        {
            var banned = reputation.store.get_banned_peers();
            Console.WriteLine($"Zbanowane węzły ({banned.Count}):");
            foreach (var s in banned)
            {
                Console.WriteLine($"  - {s.peer_id[..12]} | ocena: {s.effective_score:F2} | powód: {s.ban_reason}");
            }
        }
    }
}