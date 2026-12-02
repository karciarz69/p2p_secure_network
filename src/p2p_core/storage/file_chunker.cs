using System.Security.Cryptography;

namespace p2p_core.storage;

public static class file_chunker
{
    public const int default_chunk_size = 256 * 1024; // 256 KB

    public static string compute_sha256_hex(ReadOnlySpan<byte> data)
    {
        byte[] hash = SHA256.HashData(data);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static async Task<string> compute_file_sha256_async(
        string file_path,
        CancellationToken cancellation_token = default)
    {
        await using var stream = new FileStream(
            file_path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 81920,
            useAsync: true
        );

        byte[] hash = await SHA256.HashDataAsync(stream, cancellation_token);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static async Task<file_manifest> create_manifest_async(
        string file_path,
        int chunk_size = default_chunk_size,
        CancellationToken cancellation_token = default)
    {
        var file_info = new FileInfo(file_path);
        if (!file_info.Exists)
        {
            throw new FileNotFoundException("Nie znaleziono pliku do indeksowania.", file_path);
        }

        if (file_info.Length == 0)
        {
            throw new ArgumentException("Nie można udostępnić pustego pliku (0 B).", nameof(file_path));
        }

        var chunk_hashes = new List<string>();
        byte[] buffer = new byte[chunk_size];

        using var full_file_hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using var stream = new FileStream(
            file_path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: chunk_size,
            useAsync: true
        );

        while (true)
        {
            int bytes_read = await read_chunk_buffer_async(stream, buffer, cancellation_token);
            if (bytes_read == 0)
            {
                break;
            }

            var slice = buffer.AsSpan(0, bytes_read);
            full_file_hasher.AppendData(slice);
            chunk_hashes.Add(compute_sha256_hex(slice));
        }

        string full_hash = Convert.ToHexString(full_file_hasher.GetHashAndReset()).ToLowerInvariant();

        return new file_manifest(
            file_name: Path.GetFileName(file_path),
            file_size: file_info.Length,
            file_sha256: full_hash,
            chunk_size: chunk_size,
            chunk_hashes: chunk_hashes,
            local_path: Path.GetFullPath(file_path)
        );
    }

    public static async Task<byte[]> read_chunk_async(
        file_manifest manifest,
        int chunk_index,
        CancellationToken cancellation_token = default)
    {
        if (string.IsNullOrWhiteSpace(manifest.local_path) || !File.Exists(manifest.local_path))
        {
            throw new FileNotFoundException("Brak lokalnego pliku dla manifestu.", manifest.local_path);
        }

        if (chunk_index < 0 || chunk_index >= manifest.chunk_count)
        {
            throw new ArgumentOutOfRangeException(nameof(chunk_index));
        }

        long offset = (long)chunk_index * manifest.chunk_size;
        int bytes_to_read = (int)Math.Min(manifest.chunk_size, manifest.file_size - offset);
        byte[] buffer = new byte[bytes_to_read];

        await using var stream = new FileStream(
            manifest.local_path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: manifest.chunk_size,
            useAsync: true
        );

        stream.Seek(offset, SeekOrigin.Begin);
        await stream.ReadExactlyAsync(buffer, cancellation_token);
        return buffer;
    }

    private static async Task<int> read_chunk_buffer_async(
        Stream stream,
        byte[] buffer,
        CancellationToken cancellation_token)
    {
        int total_read = 0;
        while (total_read < buffer.Length)
        {
            int read = await stream.ReadAsync(
                buffer.AsMemory(total_read, buffer.Length - total_read),
                cancellation_token
            );

            if (read == 0)
            {
                break;
            }

            total_read += read;
        }

        return total_read;
    }
}