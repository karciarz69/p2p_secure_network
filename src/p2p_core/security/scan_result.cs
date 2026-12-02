namespace p2p_core.security;

public enum scan_status
{
    CLEAN,
    BLOCKED_BLACKLIST,
    BLOCKED_MAGIC_BYTES,
    BLOCKED_ANTIVIRUS,
    DOWNLOAD_FAILED,
    SCAN_ERROR
}

public sealed record scan_result(
    bool is_safe,
    scan_status status,
    string reason,
    string? verified_path = null,
    int rejected_chunks = 0
);

public sealed record av_scan_verdict(
    bool is_infected,
    string? threat_name,
    bool scanner_available = true
);

public interface imalware_scanner
{
    string scanner_name { get; }
    Task<av_scan_verdict> scan_file_async(string file_path, CancellationToken cancellation_token = default);
}