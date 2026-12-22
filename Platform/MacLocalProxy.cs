using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace ProxyBridge;

internal static class MacLocalProxy
{
    private const string Extension = "cloud.mesl.meslLite.PacketTunnelMac";

    internal static async Task<string?> DetectAsync()
    {
        if (!OperatingSystem.IsMacOS()) return null;
        var tested = new HashSet<IPEndPoint>();
        var preference = await MeslPortAsync().ConfigureAwait(false);
        if (preference is int port)
        {
            foreach (var address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
            {
                var endpoint = new IPEndPoint(address, port);
                tested.Add(endpoint);
                if (await VerifyAsync(endpoint).ConfigureAwait(false)) return endpoint.ToString();
            }
        }

        try
        {
            var table = await SshClient.QueryAsync("/usr/sbin/netstat", "-anv", "-p", "tcp").ConfigureAwait(false);
            if (table.Code != 0) return null;
            foreach (var group in ParseListeners(table.Output).Distinct().GroupBy(item => item.Pid))
            {
                // netstat abbreviates process names on macOS. Verify the executable path before probing.
                var process = await SshClient.QueryAsync("/bin/ps", "-p",
                    group.Key.ToString(CultureInfo.InvariantCulture), "-o", "comm=").ConfigureAwait(false);
                if (process.Code != 0 || !IsMeslExtension(process.Output.Trim())) continue;
                foreach (var item in group)
                    if (tested.Add(item.Endpoint) && await VerifyAsync(item.Endpoint).ConfigureAwait(false)) return item.Endpoint.ToString();
            }
        }
        catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException
                                   or UnauthorizedAccessException or TimeoutException or OperationCanceledException) { }
        return null;
    }

    private static async Task<int?> MeslPortAsync()
    {
        bool installed = Directory.Exists("/Applications/Mesl.app") ||
                         Directory.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Applications/Mesl.app"));
        try
        {
            var result = await SshClient.QueryAsync("/usr/bin/defaults", "read", "cloud.mesl.meslLite", "localProxyPort").ConfigureAwait(false);
            if (result.Code == 0) return MeslPreferencePort(result.Output);
        }
        catch (Exception ex) when (ex is Win32Exception or IOException or InvalidOperationException or TimeoutException) { }
        return installed ? MeslPreferencePort(null) : null;
    }

    // Mesl reserves 9688 and 9788 for its own services.
    internal static int MeslPreferencePort(string? value) =>
        int.TryParse(value?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) &&
        port is >= 1024 and <= 65535 and not (9688 or 9788) ? port : 7688;

    private static bool IsMeslExtension(string path) =>
        (path.StartsWith("/Library/SystemExtensions/", StringComparison.Ordinal) ||
         path.StartsWith("/Applications/Mesl.app/Contents/Library/SystemExtensions/", StringComparison.Ordinal)) &&
        path.EndsWith($"/{Extension}.systemextension/Contents/MacOS/{Extension}", StringComparison.Ordinal);

    internal static IEnumerable<(IPEndPoint Endpoint, int Pid)> ParseListeners(string output)
    {
        foreach (var line in output.Split('\n'))
        {
            var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 11 || fields[5] != "LISTEN" || fields[0] is not ("tcp4" or "tcp6" or "tcp46"))
                continue;
            var owner = fields[10];
            var colon = owner.LastIndexOf(':');
            if (colon < 0 || owner[..colon] is not ("cloud.mesl.meslL" or Extension) ||
                !int.TryParse(owner.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var pid) || pid <= 0)
                continue;
            var local = fields[3];
            var dot = local.LastIndexOf('.');
            if (dot < 1 || !int.TryParse(local.AsSpan(dot + 1), NumberStyles.None, CultureInfo.InvariantCulture,
                out var port) || port is < 1 or > 65535) continue;

            var host = local[..dot].Trim('[', ']');
            if (host is "*" or "0.0.0.0" or "::")
            {
                if (fields[0] != "tcp6" && host != "::")
                    yield return (new IPEndPoint(IPAddress.Loopback, port), pid);
                if (fields[0] != "tcp4" && host != "0.0.0.0")
                    yield return (new IPEndPoint(IPAddress.IPv6Loopback, port), pid);
            }
            else if (IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(address))
            {
                if ((address.AddressFamily == AddressFamily.InterNetwork && fields[0] != "tcp6") ||
                    (address.AddressFamily == AddressFamily.InterNetworkV6 && fields[0] != "tcp4"))
                    yield return (new IPEndPoint(address, port), pid);
            }
        }
    }

    internal static async Task<bool> VerifyAsync(IPEndPoint endpoint, CancellationToken cancellationToken = default)
    {
        try
        {
            return await LocalProxyProbe.ProbeAsync(endpoint, cancellationToken).ConfigureAwait(false)
                == LocalProxyProbeStatus.Verified;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }
}
