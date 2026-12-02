using p2p_core.crypto;
using p2p_core.network;

string host = "127.0.0.1";
int port = 5001;
string? bootstrap = null;

for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--host" && i + 1 < args.Length)
    {
        host = args[++i];
    }
    else if (args[i] == "--port" && i + 1 < args.Length && int.TryParse(args[i + 1], out int parsed_port))
    {
        port = parsed_port;
        i++;
    }
    else if (args[i] == "--bootstrap" && i + 1 < args.Length)
    {
        bootstrap = args[++i];
    }
}

var identity = node_identity.generate();
await using var node = new p2p_node_server(identity, host, port);
node.on_log += Console.WriteLine;

await node.start_async();

if (!string.IsNullOrWhiteSpace(bootstrap))
{
    var parts = bootstrap.Split(':');
    if (parts.Length == 2 && int.TryParse(parts[1], out int bootstrap_port))
    {
        await node.connect_to_peer_async(parts[0], bootstrap_port);
    }
}

Console.WriteLine("Dostępne komendy: peers | known | id | connect <host:port> | exit");

while (true)
{
    string? line = Console.ReadLine();
    if (line is null)
    {
        break;
    }

    string cmd = line.Trim();
    if (cmd == "exit")
    {
        break;
    }
    else if (cmd == "id")
    {
        Console.WriteLine($"Peer ID: {identity.peer_id}");
        Console.WriteLine($"Adres:   {node.advertise_host}:{node.listen_port}");
    }
    else if (cmd == "peers")
    {
        var peers = node.get_connected_peers();
        Console.WriteLine($"Aktywni sąsiedzi ({peers.Count}):");
        foreach (var peer in peers)
        {
            Console.WriteLine($"  - {peer.peer_id[..12]} @ {peer.host}:{peer.port}");
        }
    }
    else if (cmd == "known")
    {
        var known = node.get_known_peers();
        Console.WriteLine($"Znane węzły ({known.Count}):");
        foreach (var peer in known)
        {
            Console.WriteLine($"  - {peer.peer_id[..12]} @ {peer.host}:{peer.port}");
        }
    }
    else if (cmd.StartsWith("connect "))
    {
        var target = cmd["connect ".Length..].Split(':');
        if (target.Length == 2 && int.TryParse(target[1], out int target_port))
        {
            await node.connect_to_peer_async(target[0], target_port);
        }
        else
        {
            Console.WriteLine("Użycie: connect 127.0.0.1:5001");
        }
    }
}