using System.Diagnostics;

namespace ProxyBridge;

internal static class SshClient
{
    private static readonly string[] SessionDefaults = ["SessionType=default", "StdinNull=no", "ForkAfterAuthentication=no"];

    public static string Executable
    {
        get
        {
            if (!OperatingSystem.IsWindows()) return "/usr/bin/ssh";
            var native = Path.Combine(Environment.SystemDirectory, "OpenSSH", "ssh.exe");
            var hasNative = File.Exists(native);
            var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (Path.IsPathFullyQualified(programFiles))
            {
                var installed = Path.Combine(programFiles, "OpenSSH", "ssh.exe");
                if (File.Exists(installed) && (!hasNative || PreferInstalled(WindowsVersion(native), WindowsVersion(installed))))
                    return installed;
            }
            return hasNative ? native : "ssh.exe";
        }
    }

    private static Version? WindowsVersion(string path)
    {
        try
        {
            var info = FileVersionInfo.GetVersionInfo(path);
            return info.ProductVersion?.StartsWith("OpenSSH_", StringComparison.OrdinalIgnoreCase) == true
                ? new Version(info.ProductMajorPart, info.ProductMinorPart) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    // Windows 7.7 does not pass the prompt text to SSH_ASKPASS. Only switch
    // clients for that legacy case, not on machines with a working native ssh.
    internal static bool PreferInstalled(Version? native, Version? installed) =>
        native is not null && native < new Version(8, 1) && installed >= new Version(8, 1);

    internal static async Task<string[]> SessionOptionsAsync(string executable)
    {
        // OpenSSH 8.7 added all three controls. Keep overriding conflicting
        // ~/.ssh/config values on newer clients. An IgnoreUnknown command-line
        // option would replace any IgnoreUnknown list in the user's config.
        // -G never connects and -F isolates this check from Host/Match rules.
        var nullFile = OperatingSystem.IsWindows() ? "NUL" : "/dev/null";
        Task<(int Code, string Output)> Probe(string[] options) =>
            QueryAsync(executable, ["-G", "-F", nullFile, "-T", "-o", "RemoteCommand=none",
                .. options.Select(option => "-o" + option), "--", "127.0.0.1", "sh -s"]);
        try
        {
            var full = await Probe(SessionDefaults).ConfigureAwait(false);
            if (full.Code == 0) return SessionDefaults;
            var basic = await Probe([]).ConfigureAwait(false);
            if (basic.Code == 0) return LegacySessionOptions(basic.Output);
            throw new ConnectionFailure("本机 OpenSSH 不支持所需的 SSH 参数，请更新 OpenSSH 客户端。");
        }
        catch (TimeoutException)
        {
            throw new ConnectionFailure("检测本机 OpenSSH 客户端超时。");
        }
    }

    internal static string[] LegacySessionOptions(string dump)
    {
        // A vendor may have backported only a subset of the controls.
        var keys = dump.Split('\n').Select(line => line.Split(' ', 2)[0]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (!keys.Contains("hostname") || !keys.Contains("port"))
            throw new ConnectionFailure("OpenSSH 未返回有效的连接参数。");
        return SessionDefaults.Where(option => keys.Contains(option.Split('=')[0])).ToArray();
    }

    internal static async Task<(int Code, string Output)> QueryAsync(
        string executable, params string[] arguments)
    {
        var info = new ProcessStartInfo(executable)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        info.Environment["LC_ALL"] = "C";
        using var process = Process.Start(info) ?? throw new IOException("无法启动系统命令。");
        process.StandardInput.Close();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var stdout = process.StandardOutput.ReadToEndAsync(deadline.Token);
        var stderr = process.StandardError.ReadToEndAsync(deadline.Token);
        try
        {
            await Task.WhenAll(stdout, stderr, process.WaitForExitAsync(deadline.Token)).ConfigureAwait(false);
            return (process.ExitCode, await stdout.ConfigureAwait(false));
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            throw new TimeoutException("读取系统配置超时。");
        }
    }
}
