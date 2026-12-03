using p2p_core.crypto;
using p2p_core.network;
using p2p_core.reputation;
using p2p_core.security;
using p2p_core.storage;

string host = "127.0.0.1";
int port = 5001;
string? bootstrap = null;
string? data_dir = null;
string clamav_host = "127.0.0.1";
int clamav_port = 3310;
int pow_bits = 12;
bool require_clamav = false;
bool poison_mode = false;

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
    else if (args[i] == "--pow-bits" && i + 1 < args.Length && int.TryParse(args[i + 1], out int parsed_pow))
    {
        pow_bits = parsed_pow;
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
}

data_dir ??= Path.Combine(Environment.CurrentDirectory, $"node_data_{port}");

Console.WriteLine($"Generowanie tożsamości Ed25519 + Proof-of-Work ({pow_bits} bitów)...");
var identity = node_identity.generate(pow_bits);
Console.WriteLine($"Wygenerowano tożsamość {identity.short_id} w {identity.pow_solve_time.TotalMilliseconds:F1} ms (nonce={identity.pow_nonce}).");

var storage = new storage_manager(data_dir);
await using var node = new p2p_node_server(identity, host, port, pow_difficulty_bits: pow_bits);
var transfer = new file_transfer_service(node, storage)
{
    poison_outgoing_chunks = poison_mode
};

var scanners = new imalware_scanner[]
{
    new local_signature_scanner(),
    new clamav_scanner(clamav_host, clamav_port)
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

await node.start_async();

if (poison_mode)
{
    Console.WriteLine("UWAGA: Uruchomiono w trybie symulacji agresora (--poison: zatruwanie bloku #0).");
}

if (!string.IsNullOrWhiteSpace(bootstrap))
{
    var parts = bootstrap.Split(':');
    if (parts.Length == 2 && int.TryParse(parts[1], out int bootstrap_port))
    {
        await node.connect_to_peer_async(parts[0], bootstrap_port);
    }
}

Console.WriteLine("Komendy: peers | known | id | connect <host:port> | share <sciezka> | offers | download <hash> | quarantine | verified | blacklist | rep | banned | exit");

while (true)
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