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

        // Probe status differentiation: 407 auth required, non-HTTP (SOCKS5), refused, and working CONNECT tunnel.
        using (var authServer = new TcpListener(IPAddress.Loopback, 0))
        {
            authServer.Start();
            var ep = (IPEndPoint)authServer.LocalEndpoint;
            var probe = LocalProxyProbe.ProbeAsync(ep, deadline.Token);
            using var client = await authServer.AcceptTcpClientAsync(deadline.Token);
            using var s = client.GetStream();
            var buf = new byte[512];
            _ = await s.ReadAsync(buf, deadline.Token);
            await s.WriteAsync("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"u8.ToArray(), deadline.Token);
            check(await probe == LocalProxyProbeStatus.AuthRequired, "proxy probe detects 407 auth required");
        }

        using (var socksServer = new TcpListener(IPAddress.Loopback, 0))
        {
            socksServer.Start();
            var ep = (IPEndPoint)socksServer.LocalEndpoint;
            var probe = LocalProxyProbe.ProbeAsync(ep, deadline.Token);
            using var client = await socksServer.AcceptTcpClientAsync(deadline.Token);
            using var s = client.GetStream();
            var buf = new byte[512];
            _ = await s.ReadAsync(buf, deadline.Token);
            await s.WriteAsync(new byte[] { 0x05, 0x00 }, deadline.Token);
            check(await probe == LocalProxyProbeStatus.InvalidResponse, "proxy probe rejects non-HTTP (SOCKS) port");
        }

        int unusedPort;
        using (var unused = new TcpListener(IPAddress.Loopback, 0))
        {
            unused.Start();
            unusedPort = ((IPEndPoint)unused.LocalEndpoint).Port;
        }
        var refused = await LocalProxyProbe.ProbeAsync(new IPEndPoint(IPAddress.Loopback, unusedPort), deadline.Token);
        check(refused is LocalProxyProbeStatus.Refused or LocalProxyProbeStatus.Timeout, "proxy probe handles closed loopback port");

        // Working HTTP CONNECT tunnel passes verification and wins concurrent candidate detection.
        using (var goodProxy = new TcpListener(IPAddress.Loopback, 0))
        {
            goodProxy.Start();
            var ep = (IPEndPoint)goodProxy.LocalEndpoint;
            var serve = Task.Run(async () =>
            {
                using var client = await goodProxy.AcceptTcpClientAsync(deadline.Token);
                using var clientStream = client.GetStream();
                using var sr = new StreamReader(clientStream, Encoding.ASCII, false, 1024, leaveOpen: true);
                var reqLine = await sr.ReadLineAsync(deadline.Token);
                while (!string.IsNullOrEmpty(await sr.ReadLineAsync(deadline.Token))) { }
                var target = reqLine!.Split(' ')[1].Split(':');
                using var upstream = new TcpClient();
                await upstream.ConnectAsync(target[0], int.Parse(target[1]), deadline.Token);
                await clientStream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), deadline.Token);
                using var upStream = upstream.GetStream();
                var up = clientStream.CopyToAsync(upStream, deadline.Token);
                var down = upStream.CopyToAsync(clientStream, deadline.Token);
                await Task.WhenAny(up, down);
            }, deadline.Token);
            var detected = await LocalProxyProbe.DetectFirstVerifiedAsync(
                [new IPEndPoint(IPAddress.Loopback, unusedPort), ep], deadline.Token);
            check(detected == ep.ToString(), "concurrent loopback probe finds working HTTP CONNECT proxy");
            await serve.WaitAsync(TimeSpan.FromSeconds(5));
        }

        var manualInvalid = await SystemProxy.VerifyManualInputAsync("7890", deadline.Token);
        check(manualInvalid.Kind == ProxyDetectionKind.ManualInvalid && manualInvalid.IsError, "manual port-only input rejected clearly");
        var manualNonLoopback = await SystemProxy.VerifyManualInputAsync("192.0.2.10:7890", deadline.Token);
        check(manualNonLoopback.Kind == ProxyDetectionKind.ManualUnverified && !manualNonLoopback.IsError, "manual non-loopback address kept without external probe");
    }
}
