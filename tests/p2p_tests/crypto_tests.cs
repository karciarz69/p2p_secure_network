using p2p_core.crypto;
using p2p_core.protocol;

namespace p2p_tests;

public class crypto_tests
{
    [Fact]
    public void signed_envelope_passes_verification()
    {
        var identity = node_identity.generate();
        var envelope = identity.create_signed_envelope(
            message_type.HEARTBEAT,
            new heartbeat_payload(2, 5)
        );

        bool is_valid = signature_verifier.verify_envelope(envelope, identity.public_key_base64);
        Assert.True(is_valid);
    }

    [Fact]
    public void tampered_payload_fails_verification()
    {
        var identity = node_identity.generate();
        var envelope = identity.create_signed_envelope(
            message_type.HEARTBEAT,
            new heartbeat_payload(2, 5)
        );

        var tampered = envelope with { payload_json = "{\"active_connections\":999,\"shared_files_count\":0}" };

        bool is_valid = signature_verifier.verify_envelope(tampered, identity.public_key_base64);
        Assert.False(is_valid);
    }

    [Fact]
    public void spoofed_sender_id_fails_verification()
    {
        var victim = node_identity.generate();
        var attacker = node_identity.generate();

        var forged_unsigned = message_envelope.create_unsigned(
            message_type.HEARTBEAT,
            victim.peer_id,
            new heartbeat_payload(1, 0)
        );

        byte[] attacker_sig = attacker.sign_bytes(forged_unsigned.get_signable_bytes());
        var forged = forged_unsigned with { signature_base64 = Convert.ToBase64String(attacker_sig) };

        Assert.False(signature_verifier.verify_envelope(forged, attacker.public_key_base64));
        Assert.False(signature_verifier.verify_envelope(forged, victim.public_key_base64));
    }
}