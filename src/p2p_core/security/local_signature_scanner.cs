using System.Text;

namespace p2p_core.security;

public sealed record signature_rule(string rule_name, byte[] pattern);

public sealed class local_signature_scanner : imalware_scanner
{
    private static readonly string[] _eicar_parts =
    [
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-",
        "ANTIVIRUS-TEST-FILE!$H+H*"
    ];

    public const string safe_test_malware_marker = "P2P_SAFE_MALWARE_TEST_SIGNATURE_V1";

    private readonly List<signature_rule> _rules;

    public string scanner_name => "LocalRules";

    public local_signature_scanner(IEnumerable<signature_rule>? extra_rules = null)
    {
        _rules =
        [
            new signature_rule("EICAR-Standard-Test-File", Encoding.ASCII.GetBytes(string.Concat(_eicar_parts))),
            new signature_rule("CustomRule.TestMalwareSignature", Encoding.ASCII.GetBytes(safe_test_malware_marker))
        ];

        if (extra_rules is not null)
        {
            _rules.AddRange(extra_rules);
        }
    }

    public async Task<av_scan_verdict> scan_file_async(string file_path, CancellationToken cancellation_token = default)
    {
        byte[] content = await File.ReadAllBytesAsync(file_path, cancellation_token);
        var content_span = content.AsSpan();

        foreach (var rule in _rules)
        {
            if (rule.pattern.Length > 0 && content_span.IndexOf(rule.pattern) >= 0)
            {
                return new av_scan_verdict(true, rule.rule_name, scanner_available: true);
            }
        }

        return new av_scan_verdict(false, null, scanner_available: true);
    }
}