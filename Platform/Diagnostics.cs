using System.Globalization;

namespace ProxyBridge;

internal static class Diagnostics
{
    private const long MaxBytes = 512 * 1024;
    private static readonly object Gate = new();

    internal static string LogPath { get; } = ResolveLogPath();

    private static string ResolveLogPath()
    {
        var root = OperatingSystem.IsMacOS()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Library", "Logs", "ProxyBridge")
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) is { Length: > 0 } local
                    ? local
                    : Path.GetTempPath(),
                "ProxyBridge");
        return Path.Combine(root, "app.log");
    }

    internal static bool Write(string category, string message)
    {
        var clean = Sanitize(message);
        var line = $"{DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture)} [{category}] {clean}{Environment.NewLine}";
        try
        {
            lock (Gate)
            {
                var dir = Path.GetDirectoryName(LogPath);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                if (File.Exists(LogPath) && new FileInfo(LogPath).Length >= MaxBytes)
                    File.Move(LogPath, LogPath + ".1", overwrite: true);
                File.AppendAllText(LogPath, line);
                return true;
            }
        }
        catch (Exception)
        {
            return false;
        }
    }

    internal static string FormatError(Exception ex, string fallback = "操作失败，请查看日志或重试。")
    {
        var message = ex.Message?.Trim();
        if (!string.IsNullOrEmpty(message)) return message;
        var type = ex.GetType().Name;
        return string.IsNullOrEmpty(type) ? fallback : $"{fallback}（{type}）";
    }

    private static string Sanitize(string text)
    {
        if (string.IsNullOrEmpty(text)) return string.Empty;
        var single = text.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return single.Length <= 1024 ? single : single[..1024];
    }
}
