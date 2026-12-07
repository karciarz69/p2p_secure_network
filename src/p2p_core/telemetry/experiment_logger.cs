using System.Globalization;
using System.Text;

namespace p2p_core.telemetry;

public sealed class experiment_event
{
    public long timestamp_utc_ms { get; set; }
    public string node_name { get; set; } = string.Empty;
    public string peer_id { get; set; } = string.Empty;
    public string role { get; set; } = string.Empty;
    public string event_type { get; set; } = string.Empty;
    public string target_peer_id { get; set; } = string.Empty;
    public string file_sha256 { get; set; } = string.Empty;
    public double value { get; set; }
    public string details { get; set; } = string.Empty;
}

public sealed class csv_event_logger : IDisposable
{
    private readonly object _lock = new();
    private readonly StreamWriter? _writer;
    private readonly string _node_name;
    private readonly string _peer_id;
    private readonly string _role;

    public csv_event_logger(string? log_directory, string node_name, string peer_id, string role)
    {
        _node_name = node_name;
        _peer_id = peer_id;
        _role = role;

        if (string.IsNullOrWhiteSpace(log_directory))
        {
            return;
        }

        Directory.CreateDirectory(log_directory);
        string file_path = Path.Combine(log_directory, $"{sanitize(node_name)}.csv");

        _writer = new StreamWriter(file_path, append: false, encoding: new UTF8Encoding(false))
        {
            AutoFlush = true
        };

        _writer.WriteLine("timestamp_utc_ms,node_name,peer_id,role,event_type,target_peer_id,file_sha256,value,details");
    }

    public void log_event(
        string event_type,
        string target_peer_id = "",
        string file_sha256 = "",
        double value = 0.0,
        string details = "")
    {
        if (_writer is null)
        {
            return;
        }

        long now_ms = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        string line = string.Join(",",
            now_ms.ToString(CultureInfo.InvariantCulture),
            escape_csv(_node_name),
            escape_csv(_peer_id),
            escape_csv(_role),
            escape_csv(event_type),
            escape_csv(target_peer_id),
            escape_csv(file_sha256),
            value.ToString("F4", CultureInfo.InvariantCulture),
            escape_csv(details)
        );

        lock (_lock)
        {
            _writer.WriteLine(line);
        }
    }

    private static string escape_csv(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        string cleaned = input.Replace("\r", " ").Replace("\n", " ");
        if (cleaned.Contains(',') || cleaned.Contains('"'))
        {
            return $"\"{cleaned.Replace("\"", "\"\"")}\"";
        }

        return cleaned;
    }

    private static string sanitize(string raw)
    {
        foreach (char c in Path.GetInvalidFileNameChars())
        {
            raw = raw.Replace(c, '_');
        }
        return raw;
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _writer?.Dispose();
        }
    }
}