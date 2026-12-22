using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace ProxyBridge;

internal enum LocalProxyProbeStatus
{
    Verified,
    AuthRequired,
    Refused,
    Timeout,
    InvalidResponse
}

internal static class LocalProxyProbe
{
    internal static readonly int[] CommonWindowsPorts = [7890, 7897, 7688, 10809, 10808, 20171, 8080, 8888];

    internal static async Task<string?> DetectWindowsAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows()) return null;
        var candidates = ActiveLoopbackCandidates(CommonWindowsPorts);
        if (candidates.Count == 0) return null;
        return await DetectFirstVerifiedAsync(candidates, cancellationToken).ConfigureAwait(false);
    }

    internal static IReadOnlyList<IPEndPoint> ActiveLoopbackCandidates(IReadOnlyList<int> preferredPorts)
    {
        IPEndPoint[] listeners;
        try
        {
            listeners = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
        }
        catch (NetworkInformationException)
        {
            return [];
        }

        var available = new Dictionary<int, (bool V4, bool V6)>();
        foreach (var listener in listeners)
        {
            var addr = listener.Address;
            bool v4 = addr.Equals(IPAddress.Loopback) || addr.Equals(IPAddress.Any);
            bool v6 = addr.Equals(IPAddress.IPv6Loopback) || addr.Equals(IPAddress.IPv6Any);
            if (!v4 && !v6) continue;
            available.TryGetValue(listener.Port, out var flags);
            available[listener.Port] = (flags.V4 || v4, flags.V6 || v6);
        }

        var result = new List<IPEndPoint>();
        foreach (var port in preferredPorts)
        {
            if (!available.TryGetValue(port, out var flags)) continue;
            if (flags.V4) result.Add(new IPEndPoint(IPAddress.Loopback, port));
            if (flags.V6) result.Add(new IPEndPoint(IPAddress.IPv6Loopback, port));
        }
        return result;
    }

    internal static async Task<string?> DetectFirstVerifiedAsync(IReadOnlyList<IPEndPoint> candidates, CancellationToken cancellationToken = default)
    {
        if (candidates.Count == 0) return null;
        using var scope = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var tasks = candidates.Select(ep => ProbeSafeAsync(ep, scope.Token)).ToArray();
        var statuses = await Task.WhenAll(tasks).ConfigureAwait(false);
        for (int i = 0; i < candidates.Count; i++)
        {
            if (statuses[i] == LocalProxyProbeStatus.Verified)
                return candidates[i].ToString();
        }
        return null;
    }

    private static async Task<LocalProxyProbeStatus> ProbeSafeAsync(IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        try
        {
            return await ProbeAsync(endpoint, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return LocalProxyProbeStatus.Timeout;
        }
    }

    internal static async Task<LocalProxyProbeStatus> ProbeAsync(IPEndPoint endpoint, CancellationToken cancellationToken = default)
    {
        if (!IPAddress.IsLoopback(endpoint.Address) || endpoint.Port is < 1 or > 65535)
            return LocalProxyProbeStatus.InvalidResponse;

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(2));
        var token = timeout.Token;
        try
        {
            using var target = new TcpListener(IPAddress.Loopback, 0);
            target.Start(1);
            using var proxy = new TcpClient(endpoint.AddressFamily);
            await proxy.ConnectAsync(endpoint.Address, endpoint.Port, token).ConfigureAwait(false);
            using var tunnel = proxy.GetStream();
            var authority = target.LocalEndpoint.ToString();
            var connect = Encoding.ASCII.GetBytes($"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            await tunnel.WriteAsync(connect, token).ConfigureAwait(false);

            var statusCode = await ReadConnectStatusAsync(tunnel, token).ConfigureAwait(false);
            if (statusCode == 407) return LocalProxyProbeStatus.AuthRequired;
            if (statusCode is not (>= 200 and < 300)) return LocalProxyProbeStatus.InvalidResponse;

            // Some proxies wait for the first payload before opening the target socket.
            var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            var challenge = Encoding.ASCII.GetBytes($"GET /{nonce} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            await tunnel.WriteAsync(challenge, token).ConfigureAwait(false);
            using var peer = await target.AcceptTcpClientAsync(token).ConfigureAwait(false);
            using var direct = peer.GetStream();
            var received = new byte[challenge.Length];
            await direct.ReadExactlyAsync(received, token).ConfigureAwait(false);
            if (!received.AsSpan().SequenceEqual(challenge)) return LocalProxyProbeStatus.InvalidResponse;
            var reply = RandomNumberGenerator.GetBytes(16);
            await direct.WriteAsync(reply, token).ConfigureAwait(false);
            var returned = new byte[reply.Length];
            await tunnel.ReadExactlyAsync(returned, token).ConfigureAwait(false);
            return returned.AsSpan().SequenceEqual(reply)
                ? LocalProxyProbeStatus.Verified
                : LocalProxyProbeStatus.InvalidResponse;
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            return LocalProxyProbeStatus.Refused;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return LocalProxyProbeStatus.Timeout;
        }
        catch (Exception ex) when (ex is IOException or SocketException)
        {
            return LocalProxyProbeStatus.InvalidResponse;
        }
    }

    private static async Task<int> ReadConnectStatusAsync(NetworkStream stream, CancellationToken token)
    {
        var header = new byte[4096];
        var size = 0;
        while (size < header.Length)
        {
            var read = await stream.ReadAsync(header.AsMemory(size), token).ConfigureAwait(false);
            if (read == 0) return 0;
            size += read;
            if (!MatchesHttpPrefix(header, size)) return 0;
            if (header.AsSpan(0, size).IndexOf("\r\n\r\n"u8) < 0) continue;
            var end = header.AsSpan(0, size).IndexOf("\r\n"u8);
            var parts = Encoding.ASCII.GetString(header, 0, end).Split(' ', StringSplitOptions.RemoveEmptyEntries);
            return parts.Length >= 2 && parts[0] is ("HTTP/1.0" or "HTTP/1.1") && parts[1].Length == 3 &&
                   int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var code)
                ? code : 0;
        }
        return 0;
    }

    private static bool MatchesHttpPrefix(byte[] header, int size)
    {
        ReadOnlySpan<byte> prefix = "HTTP/1."u8;
        var checkLen = Math.Min(size, prefix.Length);
        return header.AsSpan(0, checkLen).SequenceEqual(prefix[..checkLen]);
    }
}
