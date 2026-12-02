using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using p2p_core.protocol;

namespace p2p_core.crypto;

public sealed class node_identity
{
    private readonly Ed25519PrivateKeyParameters _private_key;
    private readonly Ed25519PublicKeyParameters _public_key;

    public string peer_id { get; }
    public string public_key_base64 { get; }
    public string short_id => peer_id[..12];

    private node_identity(Ed25519PrivateKeyParameters private_key, Ed25519PublicKeyParameters public_key)
    {
        _private_key = private_key;
        _public_key = public_key;

        byte[] public_bytes = _public_key.GetEncoded();
        public_key_base64 = Convert.ToBase64String(public_bytes);
        peer_id = derive_peer_id(public_bytes);
    }

    public static node_identity generate()
    {
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var key_pair = generator.GenerateKeyPair();

        return new node_identity(
            (Ed25519PrivateKeyParameters)key_pair.Private,
            (Ed25519PublicKeyParameters)key_pair.Public
        );
    }

    public static string derive_peer_id(byte[] public_key_bytes)
    {
        byte[] hash = SHA256.HashData(public_key_bytes);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public byte[] sign_bytes(byte[] data)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, _private_key);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    public message_envelope create_signed_envelope<t_payload>(message_type type, t_payload payload)
    {
        var unsigned_envelope = message_envelope.create_unsigned(type, peer_id, payload);
        byte[] signature = sign_bytes(unsigned_envelope.get_signable_bytes());
        return unsigned_envelope with { signature_base64 = Convert.ToBase64String(signature) };
    }
}