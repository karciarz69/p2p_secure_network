using System.Collections.Concurrent;

namespace p2p_core.storage;

public sealed record network_file_offer(
    file_manifest manifest,
    IReadOnlyList<string> provider_peer_ids
);

public sealed class storage_manager
{
    private readonly ConcurrentDictionary<string, file_manifest> _shared_files = new();
    private readonly ConcurrentDictionary<string, file_manifest> _remote_manifests = new();
    private readonly ConcurrentDictionary<string, List<string>> _offer_providers = new();
    private readonly object _providers_lock = new();

    public string root_directory { get; }
    public string shared_directory { get; }
    public string quarantine_directory { get; }
    public string verified_directory { get; }

    public storage_manager(string root_directory)
    {
        this.root_directory = Path.GetFullPath(root_directory);
        shared_directory = Path.Combine(this.root_directory, "shared");
        quarantine_directory = Path.Combine(this.root_directory, "quarantine");
        verified_directory = Path.Combine(this.root_directory, "verified");

        Directory.CreateDirectory(shared_directory);
        Directory.CreateDirectory(quarantine_directory);
        Directory.CreateDirectory(verified_directory);
    }

    public async Task<file_manifest> index_and_store_shared_file_async(
        string source_file_path,
        int chunk_size = file_chunker.default_chunk_size,
        CancellationToken cancellation_token = default)
    {
        if (!File.Exists(source_file_path))
        {
            throw new FileNotFoundException("Plik źródłowy nie istnieje.", source_file_path);
        }

        string safe_name = sanitize_file_name(source_file_path);
        string destination_path = Path.Combine(shared_directory, safe_name);

        if (!string.Equals(Path.GetFullPath(source_file_path), Path.GetFullPath(destination_path), StringComparison.OrdinalIgnoreCase))
        {
            File.Copy(source_file_path, destination_path, overwrite: true);
        }

        var manifest = await file_chunker.create_manifest_async(destination_path, chunk_size, cancellation_token);
        _shared_files[manifest.file_sha256] = manifest;
        return manifest;
    }

    public bool try_get_shared_file(string file_sha256, out file_manifest? manifest)
    {
        return _shared_files.TryGetValue(file_sha256, out manifest);
    }

    public IReadOnlyCollection<file_manifest> get_shared_files()
    {
        return _shared_files.Values.ToList();
    }

    public void register_remote_offer(string provider_peer_id, file_manifest manifest)
    {
        _remote_manifests.TryAdd(manifest.file_sha256, manifest);

        lock (_providers_lock)
        {
            if (!_offer_providers.TryGetValue(manifest.file_sha256, out var providers))
            {
                providers = new List<string>();
                _offer_providers[manifest.file_sha256] = providers;
            }

            if (!providers.Contains(provider_peer_id))
            {
                providers.Add(provider_peer_id);
            }
        }
    }

    public IReadOnlyList<network_file_offer> get_network_offers()
    {
        var result = new List<network_file_offer>();

        lock (_providers_lock)
        {
            foreach (var (hash, manifest) in _remote_manifests)
            {
                var providers = _offer_providers.TryGetValue(hash, out var list)
                    ? list.ToList()
                    : new List<string>();

                result.Add(new network_file_offer(manifest, providers));
            }
        }

        return result;
    }

    public network_file_offer? find_offer_by_hash_or_prefix(string hash_or_prefix)
    {
        string normalized = hash_or_prefix.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(normalized))
        {
            return null;
        }

        var offers = get_network_offers();
        return offers.FirstOrDefault(o =>
            o.manifest.file_sha256.Equals(normalized, StringComparison.OrdinalIgnoreCase) ||
            o.manifest.file_sha256.StartsWith(normalized, StringComparison.OrdinalIgnoreCase)
        );
    }

    public string get_quarantine_part_path(string file_sha256)
    {
        return Path.Combine(quarantine_directory, $"{file_sha256}.part");
    }

    public string get_quarantine_final_path(string file_sha256, string original_file_name)
    {
        string safe_name = sanitize_file_name(original_file_name);
        string short_hash = file_sha256.Length >= 8 ? file_sha256[..8] : file_sha256;
        return Path.Combine(quarantine_directory, $"{short_hash}_{safe_name}");
    }

    public IReadOnlyList<string> get_quarantined_files()
    {
        return Directory.GetFiles(quarantine_directory)
            .Where(path => !path.EndsWith(".part", StringComparison.OrdinalIgnoreCase))
            .Select(Path.GetFileName)
            .Where(name => name is not null)
            .Select(name => name!)
            .ToList();
    }

    public string promote_to_verified(string quarantine_path, string file_sha256, string original_file_name)
    {
        string safe_name = sanitize_file_name(original_file_name);
        string short_hash = file_sha256.Length >= 8 ? file_sha256[..8] : file_sha256;
        string verified_path = Path.Combine(verified_directory, $"{short_hash}_{safe_name}");
        File.Move(quarantine_path, verified_path, overwrite: true);
        return verified_path;
    }

    public IReadOnlyList<string> get_verified_files()
    {
        return Directory.GetFiles(verified_directory)
            .Select(Path.GetFileName)
            .Where(name => name is not null)
            .Select(name => name!)
            .ToList();
    }

    public static string sanitize_file_name(string raw_file_name)
    {
        string file_name = Path.GetFileName(raw_file_name);
        if (string.IsNullOrWhiteSpace(file_name))
        {
            return "unnamed_file.bin";
        }

        foreach (char invalid in Path.GetInvalidFileNameChars())
        {
            file_name = file_name.Replace(invalid, '_');
        }

        return file_name;
    }
}