using System.Collections.Concurrent;

namespace p2p_core.security;

public sealed record blacklist_entry(
    string file_sha256,
    string file_name,
    string reason,
    string suspect_peer_id,
    string reported_by_peer_id,
    DateTimeOffset added_utc
);

public sealed class blacklist_store
{
    private readonly ConcurrentDictionary<string, blacklist_entry> _entries = new(StringComparer.OrdinalIgnoreCase);

    public int count => _entries.Count;

    public bool add(blacklist_entry entry)
    {
        string key = entry.file_sha256.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(key))
        {
            return false;
        }

        return _entries.TryAdd(key, entry with { file_sha256 = key });
    }

    public bool contains(string file_sha256)
    {
        if (string.IsNullOrWhiteSpace(file_sha256))
        {
            return false;
        }

        return _entries.ContainsKey(file_sha256.Trim().ToLowerInvariant());
    }

    public bool try_get(string file_sha256, out blacklist_entry? entry)
    {
        return _entries.TryGetValue(file_sha256.Trim().ToLowerInvariant(), out entry);
    }

    public IReadOnlyCollection<blacklist_entry> get_all()
    {
        return _entries.Values.OrderBy(e => e.added_utc).ToList();
    }
}