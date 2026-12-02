namespace p2p_core.protocol;

public enum message_type
{
    HELLO,
    PEER_LIST,
    HEARTBEAT,
    FILE_OFFER,
    CHUNK_REQ,
    CHUNK_DATA,
    MALWARE_ALERT,
    REPUTATION_SYNC
}