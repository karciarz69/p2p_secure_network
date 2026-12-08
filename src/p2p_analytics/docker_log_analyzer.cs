using System.Globalization;
using CsvHelper;
using p2p_core.telemetry;

namespace p2p_analytics;

public sealed record attacker_isolation_stat(
    string node_name,
    string peer_id,
    double first_ban_ms,
    double full_isolation_ms,
    int banned_by_count
);

public sealed record docker_analysis_result(
    bool has_data,
    int total_nodes,
    int honest_nodes,
    int malicious_nodes,
    int malware_detected_count,
    int alerts_received_count,
    int blacklist_blocks_count,
    int ban_events_count,
    double avg_pow_ms,
    IReadOnlyList<attacker_isolation_stat> attackers,
    IReadOnlyDictionary<string, int> event_counts
);

public static class docker_log_analyzer
{
    public static docker_analysis_result analyze(string logs_directory)
    {
        if (!Directory.Exists(logs_directory))
        {
            return empty_result();
        }

        string[] csv_files = Directory.GetFiles(logs_directory, "*.csv");
        if (csv_files.Length == 0)
        {
            return empty_result();
        }

        var all_events = new List<experiment_event>();
        var options = new CsvReaderOptions
        {
            HasHeader = true,
            FormatProvider = CultureInfo.InvariantCulture
        };

        foreach (string file in csv_files)
        {
            try
            {
                using var csv = CsvReader.FromFile(file, options);
                while (csv.Read())
                {
                    all_events.Add(new experiment_event
                    {
                        timestamp_utc_ms = long.TryParse(csv.GetString("timestamp_utc_ms"), NumberStyles.Integer, CultureInfo.InvariantCulture, out long ts) ? ts : 0,
                        node_name = csv.GetString("node_name"),
                        peer_id = csv.GetString("peer_id"),
                        role = csv.GetString("role"),
                        event_type = csv.GetString("event_type"),
                        target_peer_id = csv.GetString("target_peer_id"),
                        file_sha256 = csv.GetString("file_sha256"),
                        value = double.TryParse(csv.GetString("value"), NumberStyles.Float, CultureInfo.InvariantCulture, out double val) ? val : 0.0,
                        details = csv.GetString("details")
                    });
                }
            }
            catch { }
        }

        if (all_events.Count == 0)
        {
            return empty_result();
        }

        var node_roles = all_events
            .Where(e => !string.IsNullOrWhiteSpace(e.peer_id))
            .GroupBy(e => e.peer_id)
            .ToDictionary(g => g.Key, g => (node_name: g.First().node_name, role: g.First().role));

        int honest_nodes = node_roles.Values.Count(v => v.role == "honest");
        int malicious_nodes = node_roles.Values.Count(v => v.role == "malicious");

        var start_events = all_events.Where(e => e.event_type == "NODE_START").ToList();
        double avg_pow_ms = start_events.Count > 0 ? start_events.Average(e => e.value) : 0.0;

        var honest_events = all_events.Where(e => e.role == "honest").ToList();

        int malware_detected = honest_events.Count(e => e.event_type == "MALWARE_DETECTED");
        int alerts_received = honest_events.Count(e => e.event_type == "MALWARE_ALERT_RECEIVED");
        int blacklist_blocks = honest_events.Count(e =>
            e.event_type == "OFFER_BLOCKED_BLACKLIST" ||
            e.event_type == "DOWNLOAD_BLOCKED_BLACKLIST");
        int ban_events = honest_events.Count(e => e.event_type == "PEER_BANNED");

        var attacker_stats = new List<attacker_isolation_stat>();
        var attack_groups = all_events
            .Where(e => e.event_type == "ATTACK_SENT")
            .GroupBy(e => e.peer_id);

        foreach (var group in attack_groups)
        {
            string attacker_id = group.Key;
            string attacker_name = group.First().node_name;
            long first_attack_ts = group.Min(e => e.timestamp_utc_ms);

            var bans_for_attacker = honest_events
                .Where(e => e.event_type == "PEER_BANNED" && e.target_peer_id == attacker_id)
                .OrderBy(e => e.timestamp_utc_ms)
                .ToList();

            double first_ban_ms = bans_for_attacker.Count > 0
                ? Math.Max(0, bans_for_attacker.First().timestamp_utc_ms - first_attack_ts)
                : 0.0;

            double full_isolation_ms = bans_for_attacker.Count > 0
                ? Math.Max(0, bans_for_attacker.Last().timestamp_utc_ms - first_attack_ts)
                : 0.0;

            attacker_stats.Add(new attacker_isolation_stat(
                node_name: attacker_name,
                peer_id: attacker_id,
                first_ban_ms: first_ban_ms,
                full_isolation_ms: full_isolation_ms,
                banned_by_count: bans_for_attacker.Select(b => b.peer_id).Distinct().Count()
            ));
        }

        var event_counts = new Dictionary<string, int>
        {
            ["Wykrycia lokalne\n(ClamAV / Magic)"] = malware_detected,
            ["Rozeslane alerty\n(MALWARE_ALERT)"] = alerts_received,
            ["Blokady przed\npobraniem (BL)"] = blacklist_blocks,
            ["Izolacje wezlow\n(PEER_BANNED)"] = ban_events
        };

        return new docker_analysis_result(
            has_data: true,
            total_nodes: node_roles.Count,
            honest_nodes: honest_nodes,
            malicious_nodes: malicious_nodes,
            malware_detected_count: malware_detected,
            alerts_received_count: alerts_received,
            blacklist_blocks_count: blacklist_blocks,
            ban_events_count: ban_events,
            avg_pow_ms: avg_pow_ms,
            attackers: attacker_stats.OrderBy(a => a.node_name).ToList(),
            event_counts: event_counts
        );
    }

    private static docker_analysis_result empty_result()
    {
        return new docker_analysis_result(
            false, 0, 0, 0, 0, 0, 0, 0, 0,
            Array.Empty<attacker_isolation_stat>(),
            new Dictionary<string, int>()
        );
    }
}