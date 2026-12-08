using System.Globalization;
using System.Text.Json;

namespace ProxyBridge;

internal static class RemoteSetup
{
    internal static string Build(int remotePort, string username, string password, string marker)
    {
        if (remotePort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(remotePort));
        foreach (var token in new[] { username, password, marker })
        {
            if (string.IsNullOrEmpty(token) || token.Length > 256 ||
                token.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '_'))
                throw new ArgumentException("代理会话标识无效。");
        }

        var args = string.Join(", ", remotePort.ToString(CultureInfo.InvariantCulture),
            JsonSerializer.Serialize(username), JsonSerializer.Serialize(password), JsonSerializer.Serialize(marker));
        return $"command -v python3 >/dev/null || {{ echo '{marker}:ERROR:服务器需要 Python 3.8 或更高版本'; exit 1; }}\n" +
               "exec 3<&0\nexec python3 -I - <<'PROXYBRIDGE_PYTHON'\n" +
               Resource("session.py") + "\n" +
               "run(" + args + ", " + JsonSerializer.Serialize(Resource("shell.sh")) + ", " +
               JsonSerializer.Serialize(Resource("refresh.py")) + ", " +
               JsonSerializer.Serialize(Resource("antigravity.py")) + ", " +
               JsonSerializer.Serialize(Resource("antigravity_restart.py")) + ")\nPROXYBRIDGE_PYTHON\n";
    }

    private static string Resource(string file)
    {
        using var stream = typeof(RemoteSetup).Assembly.GetManifestResourceStream("ProxyBridge.Remote." + file)
            ?? throw new InvalidOperationException($"缺少远端组件 {file}");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().ReplaceLineEndings("\n");
    }
}
