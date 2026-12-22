using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using Microsoft.Win32;

namespace ProxyBridge;

internal enum ProxyDetectionKind
{
    SystemProxy,
    ManualVerified,
    LocalProxyDetected,
    ManualUnverified,
    ManualInvalid,
    NotFound
}

internal sealed record ProxyDetectionResult(
    ProxyDetectionKind Kind,
    string? Endpoint,
    string Message,
    bool IsError = false);

internal static class SystemProxy
{
    public static async Task<string?> DetectAsync()
    {
        var result = await DetectDetailedAsync().ConfigureAwait(false);
        return result.Endpoint;
    }

    internal static async Task<ProxyDetectionResult> DetectDetailedAsync(
        string? manualInput = null, CancellationToken cancellationToken = default)
    {
        var system = await ReadSystemProxyAsync().ConfigureAwait(false);
        if (system is not null)
            return new(ProxyDetectionKind.SystemProxy, system, $"已检测到系统代理（{system}）");

        if (!string.IsNullOrWhiteSpace(manualInput))
            return await VerifyManualInputAsync(manualInput, cancellationToken).ConfigureAwait(false);

        if (OperatingSystem.IsMacOS())
        {
            var mac = await MacLocalProxy.DetectAsync().ConfigureAwait(false);
            if (mac is not null)
                return new(ProxyDetectionKind.LocalProxyDetected, mac, $"已检测到本机代理（{mac}）");
        }
        else if (OperatingSystem.IsWindows())
        {
            var win = await LocalProxyProbe.DetectWindowsAsync(cancellationToken).ConfigureAwait(false);
            if (win is not null)
                return new(ProxyDetectionKind.LocalProxyDetected, win, $"已检测到本机代理（{win}）");
        }

        return new(ProxyDetectionKind.NotFound, null, "未检测到系统代理或常见本地 HTTP 代理，请手动填写地址和端口。");
    }

    private static async Task<string?> ReadSystemProxyAsync()
    {
        if (OperatingSystem.IsWindows())
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            return key?.GetValue("ProxyEnable") is int enabled && enabled != 0
                ? ParseWindows(key.GetValue("ProxyServer") as string) : null;
        }
        if (OperatingSystem.IsMacOS())
        {
            var result = await SshClient.QueryAsync("/usr/sbin/scutil", "--proxy").ConfigureAwait(false);
            return result.Code == 0 ? ParseMac(result.Output) : null;
        }
        return null;
    }

    internal static async Task<ProxyDetectionResult> VerifyManualInputAsync(
        string manualInput, CancellationToken cancellationToken = default)
    {
        if (!TryParse(manualInput, out var host, out var port))
            return new(ProxyDetectionKind.ManualInvalid, null,
                "未配置系统代理；当前填写的代理格式无效，例如 127.0.0.1:7890。", IsError: true);

        var normalized = $"{Bracket(host)}:{port}";
        IPEndPoint[]? endpoints = null;
        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            endpoints = [new IPEndPoint(IPAddress.Loopback, port), new IPEndPoint(IPAddress.IPv6Loopback, port)];
        else if (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip))
            endpoints = [new IPEndPoint(ip, port)];

        if (endpoints is null)
            return new(ProxyDetectionKind.ManualUnverified, null,
                "未配置系统代理，连接时将直接使用当前填写的代理地址。");

        var status = LocalProxyProbeStatus.Refused;
        foreach (var endpoint in endpoints)
        {
            status = await LocalProxyProbe.ProbeAsync(endpoint, cancellationToken).ConfigureAwait(false);
            if (status == LocalProxyProbeStatus.Verified)
                return new(ProxyDetectionKind.ManualVerified, normalized, $"未配置系统代理，当前本机代理可用（{normalized}）");
            if (status is LocalProxyProbeStatus.AuthRequired or LocalProxyProbeStatus.InvalidResponse)
                break;
        }

        return status switch
        {
            LocalProxyProbeStatus.AuthRequired => new(ProxyDetectionKind.ManualUnverified, null,
                $"未配置系统代理；{normalized} 需要身份验证，请选择免认证的 HTTP 代理端口。", IsError: true),
            LocalProxyProbeStatus.InvalidResponse => new(ProxyDetectionKind.ManualUnverified, null,
                $"未配置系统代理；{normalized} 不是可用的 HTTP 代理（可能是 SOCKS5 端口）。", IsError: true),
            LocalProxyProbeStatus.Timeout => new(ProxyDetectionKind.ManualUnverified, null,
                $"未配置系统代理；测试 {normalized} 超时，请检查代理软件状态。", IsError: true),
            _ => new(ProxyDetectionKind.ManualUnverified, null,
                $"未配置系统代理；无法连接到 {normalized}，请确认代理软件已启动。", IsError: true)
        };
    }

    internal static string? ParseWindows(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        if (!value.Contains('=')) return Normalize(value);
        foreach (var scheme in new[] { "http", "https" })
            foreach (var entry in value.Split(';', StringSplitOptions.TrimEntries))
            {
                var split = entry.IndexOf('=');
                if (split > 0 && entry[..split].Trim().Equals(scheme, StringComparison.OrdinalIgnoreCase)
                    && Normalize(entry[(split + 1)..]) is string endpoint) return endpoint;
            }
        return null;
    }

    internal static string? ParseMac(string output)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        int nestedDepth = 0;
        foreach (var line in output.Split('\n'))
        {
            if (line.Trim() == "}")
            {
                if (nestedDepth > 0) nestedDepth--;
                continue;
            }
            var i = line.IndexOf(':');
            if (i < 1) continue;
            var value = line[(i + 1)..].Trim();
            // scutil prints containers such as __SCOPED__ and ExceptionsList beneath the global dictionary.
            if (value is "<dictionary> {" or "<array> {") nestedDepth++;
            else if (nestedDepth == 0) fields[line[..i].Trim()] = value;
        }
        foreach (var scheme in new[] { "HTTP", "HTTPS" })
            if (fields.GetValueOrDefault(scheme + "Enable") == "1"
                && fields.TryGetValue(scheme + "Proxy", out var host)
                && fields.TryGetValue(scheme + "Port", out var port)
                && Normalize($"{Bracket(host)}:{port}") is string endpoint) return endpoint;
        return null;
    }

    private static string Bracket(string host) => host.Contains(':') && !host.StartsWith('[') ? $"[{host}]" : host;
    private static string? Normalize(string value) =>
        TryParse(value, out var host, out var port) ? $"{Bracket(host)}:{port}" : null;

    public static bool TryParse([NotNullWhen(true)] string? value, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        if (string.IsNullOrWhiteSpace(value)) return false;
        var authority = value.Trim();
        if (authority.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) authority = authority[7..];
        if (authority.EndsWith('/')) authority = authority[..^1];
        if (authority.IndexOfAny(['/', '\\', '?', '#', '@']) >= 0 || authority.Any(char.IsWhiteSpace)) return false;
        int i = authority.LastIndexOf(':');
        if (i < 1 || !int.TryParse(authority.AsSpan(i + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            || number is < 1 or > 65535) return false;
        var name = authority[..i];
        if (name.StartsWith('[') && name.EndsWith(']'))
        {
            name = name[1..^1];
            if (Uri.CheckHostName(name) != UriHostNameType.IPv6) return false;
        }
        else if (Uri.CheckHostName(name) is not (UriHostNameType.IPv4 or UriHostNameType.Dns)) return false;
        host = name;
        port = number;
        return true;
    }
}
