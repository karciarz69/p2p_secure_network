namespace p2p_core.reputation;

public sealed record peer_reputation_snapshot(
    string peer_id,
    double direct_score,
    double effective_score,
    bool is_banned,
    bool has_direct_events,
    int opinions_count,
    string? ban_reason
);

public sealed record reputation_update_result(
    double effective_score,
    bool is_banned,
    bool newly_banned
);

public sealed class reputation_store
{
    private sealed class peer_record
    {
        public double direct_score;
        public bool has_direct_events;
        public bool is_banned;
        public string? ban_reason;
        public readonly Dictionary<string, double> peer_opinions = new(StringComparer.Ordinal);
    }

    private readonly object _lock = new();
    private readonly Dictionary<string, peer_record> _records = new(StringComparer.Ordinal);

    public reputation_config config { get; }

    public reputation_store(reputation_config? config = null)
    {
        this.config = config ?? new reputation_config();
    }

    public void register_peer(string peer_id)
    {
        if (string.IsNullOrWhiteSpace(peer_id))
        {
            return;
        }

        lock (_lock)
        {
            get_or_create_unlocked(peer_id);
        }
    }

    public reputation_update_result record_valid_chunk(string peer_id)
    {
        return apply_direct_delta(peer_id, config.valid_chunk_reward, "poprawny blok");
    }

    public reputation_update_result record_corrupted_chunk(string peer_id)
    {
        return apply_direct_delta(peer_id, config.corrupted_chunk_penalty, "uszkodzony blok SHA-256");
    }

    public reputation_update_result record_direct_malware(string peer_id, string detector_reason)
    {
        return apply_direct_delta(peer_id, config.direct_malware_penalty, $"wykryty malware ({detector_reason})");
    }

    public reputation_update_result record_peer_opinion(
        string reporter_peer_id,
        string target_peer_id,
        double reported_score,
        string reason = "synchronizacja reputacji")
    {
        if (string.IsNullOrWhiteSpace(reporter_peer_id) ||
            string.IsNullOrWhiteSpace(target_peer_id) ||
            reporter_peer_id == target_peer_id)
        {
            return new reputation_update_result(config.initial_score, false, false);
        }

        double clamped_opinion = clamp_score(reported_score);

        lock (_lock)
        {
            if (get_reporter_weight_unlocked(reporter_peer_id) <= 0.0)
            {
                var current = get_or_create_unlocked(target_peer_id);
                return new reputation_update_result(compute_effective_score_unlocked(current), current.is_banned, false);
            }

            var target = get_or_create_unlocked(target_peer_id);
            target.peer_opinions[reporter_peer_id] = clamped_opinion;

            return evaluate_ban_unlocked(target, reason);
        }
    }

    public bool is_banned(string peer_id)
    {
        if (string.IsNullOrWhiteSpace(peer_id))
        {
            return false;
        }

        lock (_lock)
        {
            return _records.TryGetValue(peer_id, out var rec) && rec.is_banned;
        }
    }

    public double get_effective_score(string peer_id)
    {
        lock (_lock)
        {
            if (!_records.TryGetValue(peer_id, out var rec))
            {
                return config.initial_score;
            }

            return compute_effective_score_unlocked(rec);
        }
    }

    public Dictionary<string, double> get_direct_opinions_to_share()
    {
        lock (_lock)
        {
            var result = new Dictionary<string, double>(StringComparer.Ordinal);
            foreach (var (peer_id, rec) in _records)
            {
                if (rec.has_direct_events)
                {
                    result[peer_id] = Math.Round(rec.direct_score, 4);
                }
            }
            return result;
        }
    }

    public IReadOnlyList<peer_reputation_snapshot> get_all_snapshots()
    {
        lock (_lock)
        {
            return _records
                .Select(kvp => new peer_reputation_snapshot(
                    peer_id: kvp.Key,
                    direct_score: kvp.Value.direct_score,
                    effective_score: compute_effective_score_unlocked(kvp.Value),
                    is_banned: kvp.Value.is_banned,
                    has_direct_events: kvp.Value.has_direct_events,
                    opinions_count: kvp.Value.peer_opinions.Count,
                    ban_reason: kvp.Value.ban_reason
                ))
                .OrderByDescending(s => s.effective_score)
                .ToList();
        }
    }

    public IReadOnlyList<peer_reputation_snapshot> get_banned_peers()
    {
        return get_all_snapshots().Where(s => s.is_banned).ToList();
    }

    private reputation_update_result apply_direct_delta(string peer_id, double delta, string reason)
    {
        if (string.IsNullOrWhiteSpace(peer_id))
        {
            return new reputation_update_result(config.initial_score, false, false);
        }

        lock (_lock)
        {
            var rec = get_or_create_unlocked(peer_id);
            rec.direct_score = clamp_score(rec.direct_score + delta);
            rec.has_direct_events = true;

            return evaluate_ban_unlocked(rec, reason);
        }
    }

    private reputation_update_result evaluate_ban_unlocked(peer_record rec, string reason)
    {
        double effective = compute_effective_score_unlocked(rec);
        bool newly_banned = false;

        if (!rec.is_banned && (effective <= config.ban_threshold || rec.direct_score <= config.ban_threshold))
        {
            rec.is_banned = true;
            rec.ban_reason = reason;
            newly_banned = true;
        }

        return new reputation_update_result(effective, rec.is_banned, newly_banned);
    }

    private double compute_effective_score_unlocked(peer_record rec)
    {
        double self_weight = rec.has_direct_events
            ? config.direct_experience_self_weight
            : config.base_self_weight;

        double weighted_sum = self_weight * rec.direct_score;
        double total_weight = self_weight;

        foreach (var (reporter_id, score) in rec.peer_opinions)
        {
            double w = get_reporter_weight_unlocked(reporter_id);
            if (w <= 0.0)
            {
                continue;
            }

            weighted_sum += w * score;
            total_weight += w;
        }

        return clamp_score(weighted_sum / total_weight);
    }

    private double get_reporter_weight_unlocked(string reporter_id)
    {
        if (!_records.TryGetValue(reporter_id, out var reporter))
        {
            return Math.Max(0.0, config.initial_score);
        }

        if (reporter.is_banned)
        {
            return 0.0;
        }

        return Math.Max(0.0, reporter.direct_score);
    }

    private peer_record get_or_create_unlocked(string peer_id)
    {
        if (!_records.TryGetValue(peer_id, out var rec))
        {
            rec = new peer_record
            {
                direct_score = config.initial_score
            };
            _records[peer_id] = rec;
        }

        return rec;
    }

    private static double clamp_score(double value)
    {
        return Math.Clamp(value, -1.0, 1.0);
    }
}