using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using Microsoft.Win32;

namespace ProxyBridge;

internal static class SystemProxy
{
    public static async Task<string?> DetectAsync()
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
            if (result.Code == 0 && ParseMac(result.Output) is string endpoint) return endpoint;
            return await MacLocalProxy.DetectAsync().ConfigureAwait(false);
        }
        return null;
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
