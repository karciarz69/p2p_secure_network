using System.Buffers.Binary;
using System.Diagnostics;
using System.Numerics;
using System.Security.Cryptography;

namespace p2p_core.crypto;

public sealed record pow_solution(
    ulong nonce,
    string hash_hex,
    int difficulty_bits,
    long attempts,
    TimeSpan elapsed
);

public static class proof_of_work
{
    public static pow_solution solve(
        string public_key_base64,
        int difficulty_bits,
        CancellationToken cancellation_token = default)
    {
        if (difficulty_bits <= 0)
        {
            return new pow_solution(0, string.Empty, 0, 0, TimeSpan.Zero);
        }

        if (difficulty_bits > 256)
        {
            throw new ArgumentOutOfRangeException(nameof(difficulty_bits), "Trudność PoW musi mieścić się w zakresie 0..256 bitów.");
        }

        byte[] public_key_bytes = Convert.FromBase64String(public_key_base64);
        byte[] input_buffer = new byte[public_key_bytes.Length + sizeof(ulong)];
        Buffer.BlockCopy(public_key_bytes, 0, input_buffer, 0, public_key_bytes.Length);

        Span<byte> hash_buffer = stackalloc byte[32];
        var stopwatch = Stopwatch.StartNew();

        ulong nonce = 0;
        long attempts = 0;

        while (true)
        {
            if ((attempts & 0x3FFF) == 0)
            {
                cancellation_token.ThrowIfCancellationRequested();
            }

            BinaryPrimitives.WriteUInt64BigEndian(input_buffer.AsSpan(public_key_bytes.Length, sizeof(ulong)), nonce);
            SHA256.HashData(input_buffer, hash_buffer);
            attempts++;

            if (count_leading_zero_bits(hash_buffer) >= difficulty_bits)
            {
                stopwatch.Stop();
                return new pow_solution(
                    nonce: nonce,
                    hash_hex: Convert.ToHexString(hash_buffer).ToLowerInvariant(),
                    difficulty_bits: difficulty_bits,
                    attempts: attempts,
                    elapsed: stopwatch.Elapsed
                );
            }

            nonce++;
        }
    }

    public static bool verify(string public_key_base64, ulong nonce, int difficulty_bits)
    {
        if (difficulty_bits <= 0)
        {
            return true;
        }

        if (difficulty_bits > 256 || string.IsNullOrWhiteSpace(public_key_base64))
        {
            return false;
        }

        try
        {
            byte[] public_key_bytes = Convert.FromBase64String(public_key_base64);
            byte[] input_buffer = new byte[public_key_bytes.Length + sizeof(ulong)];
            Buffer.BlockCopy(public_key_bytes, 0, input_buffer, 0, public_key_bytes.Length);
            BinaryPrimitives.WriteUInt64BigEndian(input_buffer.AsSpan(public_key_bytes.Length, sizeof(ulong)), nonce);

            Span<byte> hash_buffer = stackalloc byte[32];
            SHA256.HashData(input_buffer, hash_buffer);

            return count_leading_zero_bits(hash_buffer) >= difficulty_bits;
        }
        catch
        {
            return false;
        }
    }

    public static int count_leading_zero_bits(ReadOnlySpan<byte> hash)
    {
        int total_zeros = 0;

        foreach (byte b in hash)
        {
            if (b == 0)
            {
                total_zeros += 8;
                continue;
            }

            total_zeros += BitOperations.LeadingZeroCount((uint)b) - 24;
            break;
        }

        return total_zeros;
    }
}