namespace p2p_core.protocol;

public sealed record peer_endpoint(
    string peer_id,
    string host,
    int port,
    string public_key_base64
);

public sealed record hello_payload(
    string public_key_base64,
    string listen_host,
    int listen_port,
    ulong pow_nonce
);

public sealed record peer_list_payload(
    List<peer_endpoint> peers
);

public sealed record heartbeat_payload(
    int active_connections,
    int shared_files_count
);

public sealed record file_offer_payload(
    string file_name,
    long file_size,
    string file_sha256,
    int chunk_size,
    List<string> chunk_hashes
);

public sealed record chunk_req_payload(
    string file_sha256,
    int chunk_index
);

public sealed record chunk_data_payload(
    string file_sha256,
    int chunk_index,
    string data_base64,
    string chunk_sha256
);

public sealed record malware_alert_payload(
    string file_sha256,
    string suspect_peer_id,
    string detector_reason,
    string file_name
);

public sealed record reputation_sync_payload(
    Dictionary<string, double> peer_scores
);