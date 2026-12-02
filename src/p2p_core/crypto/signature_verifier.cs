using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using p2p_core.protocol;

namespace p2p_core.crypto;

public static class signature_verifier
{
    public static bool verify_envelope(message_envelope envelope, string public_key_base64)
    {
        if (string.IsNullOrWhiteSpace(envelope.signature_base64) ||
            string.IsNullOrWhiteSpace(public_key_base64))
        {
            return false;
        }

        try
        {
            byte[] public_key_bytes = Convert.FromBase64String(public_key_base64);
            if (public_key_bytes.Length != Ed25519PublicKeyParameters.KeySize)
            {
                return false;
            }

            string expected_peer_id = node_identity.derive_peer_id(public_key_bytes);
            if (!string.Equals(expected_peer_id, envelope.sender_id, StringComparison.Ordinal))
            {
                return false;
            }

            byte[] signature_bytes = Convert.FromBase64String(envelope.signature_base64);
            byte[] data_bytes = envelope.get_signable_bytes();

            var public_key = new Ed25519PublicKeyParameters(public_key_bytes, 0);
            var verifier = new Ed25519Signer();
            verifier.Init(false, public_key);
            verifier.BlockUpdate(data_bytes, 0, data_bytes.Length);

            return verifier.VerifySignature(signature_bytes);
        }
        catch
        {
            return false;
        }
    }
}