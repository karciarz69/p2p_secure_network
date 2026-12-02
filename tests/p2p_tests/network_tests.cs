using System.Net.Sockets;
using p2p_core.crypto;
using p2p_core.network;
using p2p_core.protocol;

namespace p2p_tests;

public class network_tests
{
    [Fact]
    public async Task three_nodes_discover_each_other_via_bootstrap_and_gossip()
    {
        var fast_gossip = TimeSpan.FromMilliseconds(300);

        await using var node_a = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0, fast_gossip);
        await using var node_b = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0, fast_gossip);
        await using var node_c = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0, fast_gossip);

        await node_a.start_async();
        await node_b.start_async();
        await node_c.start_async();

        // B i C łączą się wyłącznie z węzłem bootstrap (A)
        await node_b.connect_to_peer_async("127.0.0.1", node_a.listen_port);
        await node_c.connect_to_peer_async("127.0.0.1", node_a.listen_port);

        // Czekamy maksymalnie 5 sekund, aż B i C odkryją się przez gossip i utworzą pełną siatkę
        var deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (node_a.get_connected_peers().Count == 2 &&
                node_b.get_connected_peers().Count == 2 &&
                node_c.get_connected_peers().Count == 2)
            {
                break;
            }
            await Task.Delay(100);
        }

        Assert.Equal(2, node_a.get_connected_peers().Count);
        Assert.Equal(2, node_b.get_connected_peers().Count);
        Assert.Equal(2, node_c.get_connected_peers().Count);
    }

    [Fact]
    public async Task node_rejects_hello_with_invalid_signature()
    {
        await using var node_a = new p2p_node_server(node_identity.generate(), "127.0.0.1", 0);
        await node_a.start_async();

        var fake_identity = node_identity.generate();
        var hello = new hello_payload(fake_identity.public_key_base64, "127.0.0.1", 59999, 0);
        var bad_envelope = message_envelope.create_unsigned(message_type.HELLO, fake_identity.peer_id, hello)
            with
        { signature_base64 = Convert.ToBase64String(new byte[64]) };

        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", node_a.listen_port);
        await frame_codec.write_frame_async(client.GetStream(), bad_envelope);

        await Task.Delay(300);

        Assert.Equal(1, node_a.rejected_signatures_count);
        Assert.Empty(node_a.get_connected_peers());
    }
}