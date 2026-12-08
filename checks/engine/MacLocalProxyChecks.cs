using System.Net;
using System.Net.Sockets;
using System.Text;
using ProxyBridge;

internal static class MacLocalProxyChecks
{
    internal static async Task RunAsync(Action<bool, string> check)
    {
        check(MacLocalProxy.MeslPreferencePort(" 51234\n") == 51234, "Mesl custom proxy port");
        check(new string?[] { null, "", "0", "1023", "65536", "9788", "9688", "invalid" }
            .All(value => MacLocalProxy.MeslPreferencePort(value) == 7688), "Mesl default and reserved ports");
        const string table = """
            Active Internet connections (including servers)
            Proto Recv-Q Send-Q Local Address          Foreign Address        (state)      rxbytes txbytes rhiwat shiwat             process:pid
            tcp4       0      0 127.0.0.1.51683        *.*                    LISTEN             0       0 131072 131072     cloud.mesl.meslL:742
            tcp6       0      0 ::1.51683              *.*                    LISTEN             0       0 131072 131072     cloud.mesl.meslL:742
            tcp4       0      0 127.0.0.1.51684        *.*                    LISTEN             0       0 131072 131072         other-daemon:751
            tcp4       0      0 192.0.2.8.51685        *.*                    LISTEN             0       0 131072 131072     cloud.mesl.meslL:742
            tcp4       0      0 127.0.0.1.51686        127.0.0.1.49876        ESTABLISHED       47      23 131072 131072     cloud.mesl.meslL:742
            """;
        var listeners = MacLocalProxy.ParseListeners(table).ToArray();
        check(listeners.SequenceEqual([
            (new IPEndPoint(IPAddress.Loopback, 51683), 742),
            (new IPEndPoint(IPAddress.IPv6Loopback, 51683), 742)
        ]), "macOS netstat: only Mesl TCP listeners on loopback");
        var next = MacLocalProxy.ParseListeners(table.Replace(".51683", ".59421")).ToArray();
        check(next.Length == 2 && next.All(listener => listener.Endpoint.Port == 59421),
            "macOS netstat: rediscovery uses the new listener port");
        var wildcard = MacLocalProxy.ParseListeners(
            "tcp46 0 0 *.49160 *.* LISTEN 0 0 131072 131072 cloud.mesl.meslL:742").ToArray();
        check(wildcard.SequenceEqual([
            (new IPEndPoint(IPAddress.Loopback, 49160), 742),
            (new IPEndPoint(IPAddress.IPv6Loopback, 49160), 742)
        ]), "macOS netstat: wildcard listener offers only loopback probe targets");

        // A plain HTTP server can accept CONNECT and return 200 without forwarding anything.
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var verified = MacLocalProxy.VerifyAsync((IPEndPoint)server.LocalEndpoint, deadline.Token);
        using var peer = await server.AcceptTcpClientAsync(deadline.Token);
        using var stream = peer.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, leaveOpen: true);
        var first = await reader.ReadLineAsync(deadline.Token);
        check(first?.StartsWith("CONNECT 127.0.0.1:", StringComparison.Ordinal) == true,
            "proxy verification targets its temporary loopback listener");
        await stream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), deadline.Token);
        check(!await verified, "HTTP 200 without a functioning CONNECT tunnel fails verification");
    }
}
