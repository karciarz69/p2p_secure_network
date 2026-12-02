using p2p_core.protocol;

namespace p2p_core.storage;

public sealed record file_manifest(
    string file_name,
    long file_size,
    string file_sha256,
    int chunk_size,
    IReadOnlyList<string> chunk_hashes,
    string? local_path = null
)
{
    public int chunk_count => chunk_hashes.Count;

    public file_offer_payload to_offer_payload()
    {
        return new file_offer_payload(
            file_name: file_name,
            file_size: file_size,
            file_sha256: file_sha256,
            chunk_size: chunk_size,
            chunk_hashes: chunk_hashes.ToList()
        );
    }

    public static file_manifest from_offer_payload(file_offer_payload payload)
    {
        return new file_manifest(
            file_name: payload.file_name,
            file_size: payload.file_size,
            file_sha256: payload.file_sha256,
            chunk_size: payload.chunk_size,
            chunk_hashes: payload.chunk_hashes.ToList()
        );
    }
}

public sealed record download_result(
    bool success,
    string? quarantine_path,
    string? error_message,
    int rejected_chunks,
    file_manifest? manifest = null,
    IReadOnlyList<string>? source_peer_ids = null,
    bool blocked_by_blacklist = false
);