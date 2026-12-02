using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace p2p_core.protocol;

public sealed record message_envelope(
    [property: JsonConverter(typeof(JsonStringEnumConverter))]
    message_type type,
    string sender_id,
    long timestamp_utc,
    string payload_json,
    string signature_base64
)
{
    public byte[] get_signable_bytes()
    {
        string canonical = $"{type}|{sender_id}|{timestamp_utc}|{payload_json}";
        return Encoding.UTF8.GetBytes(canonical);
    }

    public t_payload? deserialize_payload<t_payload>()
    {
        return JsonSerializer.Deserialize<t_payload>(payload_json);
    }

    public static message_envelope create_unsigned<t_payload>(
        message_type type,
        string sender_id,
        t_payload payload)
    {
        string json = JsonSerializer.Serialize(payload);
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return new message_envelope(type, sender_id, timestamp, json, string.Empty);
    }
}