using System.Buffers.Binary;
using System.Text.Json;

namespace p2p_core.protocol;

public static class frame_codec
{
    public const int length_prefix_size = 4;
    public const int max_frame_size = 1024 * 1024; // 1 MB

    public static async Task write_frame_async(
        Stream stream,
        message_envelope envelope,
        CancellationToken cancellation_token = default)
    {
        byte[] json_bytes = JsonSerializer.SerializeToUtf8Bytes(envelope);

        if (json_bytes.Length > max_frame_size)
        {
            throw new InvalidOperationException($"Przekroczono maksymalny rozmiar ramki: {json_bytes.Length} B.");
        }

        byte[] frame = new byte[length_prefix_size + json_bytes.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(0, length_prefix_size), json_bytes.Length);
        Buffer.BlockCopy(json_bytes, 0, frame, length_prefix_size, json_bytes.Length);

        await stream.WriteAsync(frame, cancellation_token);
        await stream.FlushAsync(cancellation_token);
    }

    public static async Task<message_envelope?> read_frame_async(
        Stream stream,
        CancellationToken cancellation_token = default)
    {
        byte[] length_buffer = new byte[length_prefix_size];

        try
        {
            await stream.ReadExactlyAsync(length_buffer, cancellation_token);
        }
        catch (EndOfStreamException)
        {
            return null;
        }

        int payload_length = BinaryPrimitives.ReadInt32BigEndian(length_buffer);

        if (payload_length <= 0 || payload_length > max_frame_size)
        {
            throw new InvalidDataException($"Nieprawidłowy rozmiar ramki: {payload_length} B.");
        }

        byte[] json_buffer = new byte[payload_length];
        await stream.ReadExactlyAsync(json_buffer, cancellation_token);

        return JsonSerializer.Deserialize<message_envelope>(json_buffer);
    }
}