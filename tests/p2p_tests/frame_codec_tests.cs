using p2p_core.protocol;

namespace p2p_tests;

public class frame_codec_tests
{
    [Fact]
    public async Task write_and_read_frame_roundtrip_preserves_data()
    {
        var payload = new malware_alert_payload(
            file_sha256: "e3b0c44298fc1c149afbf4c8996fb924",
            suspect_peer_id: "peer_evil_01",
            detector_reason: "ClamAV: Eicar-Signature",
            file_name: "faktura.pdf.exe"
        );

        var original = message_envelope.create_unsigned(
            message_type.MALWARE_ALERT,
            "peer_honest_01",
            payload
        );

        using var memory_stream = new MemoryStream();
        await frame_codec.write_frame_async(memory_stream, original);

        memory_stream.Position = 0;
        var decoded = await frame_codec.read_frame_async(memory_stream);

        Assert.NotNull(decoded);
        Assert.Equal(message_type.MALWARE_ALERT, decoded.type);
        Assert.Equal("peer_honest_01", decoded.sender_id);

        var decoded_payload = decoded.deserialize_payload<malware_alert_payload>();
        Assert.NotNull(decoded_payload);
        Assert.Equal("ClamAV: Eicar-Signature", decoded_payload.detector_reason);
    }
}