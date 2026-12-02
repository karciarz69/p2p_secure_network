namespace p2p_core.security;

public sealed record magic_validation_result(
    bool is_valid,
    string reason
);

public static class magic_bytes_validator
{
    private static readonly HashSet<string> _blocked_extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".msi", ".com", ".pif", ".sh"
    };

    private static readonly byte[] _pe_mz = [0x4D, 0x5A]; // MZ (Windows PE)
    private static readonly byte[] _elf = [0x7F, 0x45, 0x4C, 0x46]; // \x7FELF (Linux ELF)
    private static readonly byte[] _macho_be_32 = [0xFE, 0xED, 0xFA, 0xCE];
    private static readonly byte[] _macho_be_64 = [0xFE, 0xED, 0xFA, 0xCF];
    private static readonly byte[] _macho_le_32 = [0xCE, 0xFA, 0xED, 0xFE];
    private static readonly byte[] _macho_le_64 = [0xCF, 0xFA, 0xED, 0xFE];
    private static readonly byte[] _shebang = [0x23, 0x21]; // #!

    private static readonly byte[] _pdf_magic = [0x25, 0x50, 0x44, 0x46, 0x2D]; // %PDF-
    private static readonly byte[] _png_magic = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    private static readonly byte[] _jpg_magic = [0xFF, 0xD8, 0xFF];
    private static readonly byte[] _zip_magic = [0x50, 0x4B, 0x03, 0x04];
    private static readonly byte[] _zip_empty_magic = [0x50, 0x4B, 0x05, 0x06];

    public static async Task<magic_validation_result> validate_async(
        string file_path,
        string declared_file_name,
        CancellationToken cancellation_token = default)
    {
        string ext = Path.GetExtension(declared_file_name);

        if (_blocked_extensions.Contains(ext))
        {
            return new magic_validation_result(
                false,
                $"MagicBytes: niedozwolone rozszerzenie wykonywalne '{ext}' w pliku '{declared_file_name}'."
            );
        }

        byte[] header = new byte[16];
        int bytes_read;
        await using (var stream = new FileStream(file_path, FileMode.Open, FileAccess.Read, FileShare.Read, 64, useAsync: true))
        {
            bytes_read = await stream.ReadAsync(header, cancellation_token);
        }

        var span = header.AsSpan(0, bytes_read);

        if (starts_with(span, _pe_mz))
        {
            return new magic_validation_result(false, $"MagicBytes: wykryto binarny nagłówek PE (MZ) zamaskowany jako '{ext}'.");
        }

        if (starts_with(span, _elf))
        {
            return new magic_validation_result(false, $"MagicBytes: wykryto binarny nagłówek ELF zamaskowany jako '{ext}'.");
        }

        if (starts_with(span, _macho_be_32) || starts_with(span, _macho_be_64) ||
            starts_with(span, _macho_le_32) || starts_with(span, _macho_le_64))
        {
            return new magic_validation_result(false, $"MagicBytes: wykryto binarny nagłówek Mach-O zamaskowany jako '{ext}'.");
        }

        if (starts_with(span, _shebang))
        {
            return new magic_validation_result(false, $"MagicBytes: wykryto nagłówek skryptu (#!) zamaskowany jako '{ext}'.");
        }

        if (ext.Equals(".pdf", StringComparison.OrdinalIgnoreCase) && !starts_with(span, _pdf_magic))
        {
            return new magic_validation_result(false, "MagicBytes: plik .pdf nie zawiera wymaganego nagłówka %PDF-.");
        }

        if (ext.Equals(".png", StringComparison.OrdinalIgnoreCase) && !starts_with(span, _png_magic))
        {
            return new magic_validation_result(false, "MagicBytes: plik .png nie zawiera wymaganego nagłówka PNG.");
        }

        if ((ext.Equals(".jpg", StringComparison.OrdinalIgnoreCase) || ext.Equals(".jpeg", StringComparison.OrdinalIgnoreCase)) &&
            !starts_with(span, _jpg_magic))
        {
            return new magic_validation_result(false, "MagicBytes: plik JPEG nie zawiera wymaganego nagłówka FF D8 FF.");
        }

        if (ext.Equals(".zip", StringComparison.OrdinalIgnoreCase) &&
            !starts_with(span, _zip_magic) && !starts_with(span, _zip_empty_magic))
        {
            return new magic_validation_result(false, "MagicBytes: plik .zip nie zawiera wymaganego nagłówka PK.");
        }

        return new magic_validation_result(true, "OK");
    }

    private static bool starts_with(ReadOnlySpan<byte> buffer, ReadOnlySpan<byte> prefix)
    {
        return buffer.Length >= prefix.Length && buffer[..prefix.Length].SequenceEqual(prefix);
    }
}