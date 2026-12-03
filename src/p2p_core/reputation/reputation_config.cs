namespace p2p_core.reputation;

public sealed record reputation_config(
    double initial_score = 0.20,
    double ban_threshold = -0.50,
    double valid_chunk_reward = 0.05,
    double corrupted_chunk_penalty = -0.40,
    double direct_malware_penalty = -1.00,
    double malware_alert_opinion_score = -1.00,
    double base_self_weight = 0.25,
    double direct_experience_self_weight = 0.80
);