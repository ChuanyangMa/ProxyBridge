using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ProxyBridge;

public sealed record BridgeOptions(string Alias, string Address, string User, int Port,
    string Password, string ProxyHost, int ProxyPort)
{
    public override string ToString() => $"{User}@{Address}:{Port}";
}

internal sealed class ConnectionFailure(string message, bool retryable = false) : Exception(message)
{
    internal bool Retryable { get; } = retryable;
}

internal static class SshSession
{
    private static readonly Regex Allocation = new(@"^Allocated port (\d{1,5}) for remote forward to 127\.0\.0\.1:(\d{1,5})$");
    private static readonly Regex HostPrompt = new(@"The authenticity of host '(?<host>[\p{L}\p{N}_.:\[\]%() +\-]{1,520})' can't be established\.");
    private static readonly Regex KeyPrint = new(@"\b(?<type>[A-Z0-9-]{2,30}) key fingerprint is (?<fp>SHA256:[A-Za-z0-9+/]{43}=?)(?:\.|\s|$)");
    private static readonly Regex LoginName = new(@"\A[\p{L}\p{N}_][\p{L}\p{N}_.+\-]{0,254}\z");

    internal static string HelperExecutable
    {
        get
        {
            var executable = Environment.ProcessPath ?? throw new ConnectionFailure("无法定位 SSH 认证程序。");
            if (!Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase)) return executable;
            var name = Assembly.GetEntryAssembly()?.GetName().Name;
            var appHost = Path.Combine(AppContext.BaseDirectory, name + (OperatingSystem.IsWindows() ? ".exe" : ""));
            return File.Exists(appHost) ? appHost : throw new ConnectionFailure("请通过 ProxyBridge 应用启动 SSH 连接。");
        }
    }

    internal static bool IsTrustQuestion(string prompt) =>
        prompt.Contains("Are you sure you want to continue connecting", StringComparison.Ordinal);

    internal static void Validate(BridgeOptions options)
    {
        if (options.Port is < 1 or > 65535 || options.ProxyPort is < 1 or > 65535)
            throw new ArgumentException("端口应在 1 到 65535 之间。");
        if (!LoginName.IsMatch(options.User)) throw new ArgumentException("请输入有效的 SSH 用户名。");
        if (!ValidHost(options.Address) || !ValidHost(options.ProxyHost))
            throw new ArgumentException("请输入有效的主机名或 IP 地址。");
        if (options.Alias.Length != 0 && !HostDiscovery.IsTarget(options.Alias))
            throw new ArgumentException("SSH Host 格式无效。");
        if (options.Password.IndexOfAny(['\r', '\n', '\0']) >= 0 || Encoding.UTF8.GetByteCount(options.Password) > 8192)
            throw new ArgumentException("SSH 密码格式无效。");
    }

    private static bool ValidHost(string value)
    {
        if (value.Length is 0 or > 253 || value[0] == '-') return false;
        if (IPAddress.TryParse(value, out _))
            return Regex.IsMatch(value, @"\A[\p{L}\p{N}_.:%\-]+\z");
        return Regex.IsMatch(value, @"\A[\p{L}\p{N}_.\-]+\z");
    }

    internal static async Task<string?> RespondAsync(string prompt, BridgeOptions options,
        Func<string, Task<bool>>? confirm, Func<string, Task<string?>>? secret)
    {
        if (prompt.Length > 8192) return null;
        prompt = prompt.Trim();
        if (IsTrustQuestion(prompt))
        {
            var host = HostPrompt.Match(prompt);
            var fingerprint = KeyPrint.Match(prompt);
            if (confirm is null || !host.Success || !fingerprint.Success) return null;
            var message = $"{host.Groups["host"].Value}\n{fingerprint.Groups["type"].Value}  {fingerprint.Groups["fp"].Value}";
            return await confirm(message).ConfigureAwait(false) ? "yes" : null;
        }
        if (options.Password.Length > 0)
        {
            var prefix = options.User + "@";
            return prompt.StartsWith(prefix, StringComparison.Ordinal) &&
                prompt[prefix.Length..].Equals(options.Address + "'s password:", StringComparison.OrdinalIgnoreCase) ? options.Password : null;
        }
        if (secret is not null && prompt.StartsWith("Enter passphrase for key '", StringComparison.Ordinal) &&
            prompt.EndsWith("':", StringComparison.Ordinal) && !prompt.Any(char.IsControl))
        {
            var path = prompt["Enter passphrase for key '".Length..^2];
            return await secret($"解锁 SSH 私钥\n{Path.GetFileName(path)}").ConfigureAwait(false);
        }
        return null;
    }

    internal static async Task<ProcessStartInfo> CreateStartInfoAsync(BridgeOptions options, int gatewayPort,
        PromptBroker broker, string? sshExecutable = null)
    {
        sshExecutable ??= SshClient.Executable;
        var sessionOptions = await SshClient.SessionOptionsAsync(sshExecutable).ConfigureAwait(false);
        var executable = HelperExecutable;
        var info = new ProcessStartInfo(sshExecutable)
        {
            WorkingDirectory = Path.GetDirectoryName(executable)!,
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        info.Environment["LC_ALL"] = "C";
        info.Environment[AskPass.PipeVariable] = broker.Name;
        info.Environment[AskPass.CapabilityVariable] = broker.Capability;
        info.Environment["DISPLAY"] = "ProxyBridge";
        info.Environment["SSH_ASKPASS_REQUIRE"] = "force";
        info.Environment["SSH_ASKPASS"] = OperatingSystem.IsWindows() ? @".\" + Path.GetFileName(executable) : executable;
        var args = info.ArgumentList;
        args.Add("-T");
        foreach (var option in new[] {
            "BatchMode=no", "StrictHostKeyChecking=ask", "FingerprintHash=sha256", "UpdateHostKeys=no",
            "ExitOnForwardFailure=yes", "ConnectTimeout=12", "ServerAliveInterval=15", "ServerAliveCountMax=3",
            "ForwardAgent=no", "ForwardX11=no", "PermitLocalCommand=no",
            "RemoteCommand=none", "ControlMaster=no", "ControlPath=none", "LogLevel=INFO",
            "ClearAllForwardings=no",
            "NumberOfPasswordPrompts=1", "KbdInteractiveAuthentication=no", $"HostName={options.Address}",
            options.Password.Length == 0 ? "PubkeyAuthentication=yes" : "PasswordAuthentication=yes",
            options.Password.Length == 0 ? "PreferredAuthentications=publickey" : "PreferredAuthentications=password"
        }.Concat(sessionOptions))
        {
            args.Add("-o");
            args.Add(option);
        }
        args.Add("-p"); args.Add(options.Port.ToString(CultureInfo.InvariantCulture));
        args.Add("-l"); args.Add(options.User);
        args.Add("-R"); args.Add($"127.0.0.1:0:127.0.0.1:{gatewayPort}");
        args.Add("--");
        args.Add(options.Alias.Length == 0 ? options.Address : options.Alias[(options.Alias.LastIndexOf('@') + 1)..]);
        args.Add("sh -s");
        return info;
    }

    internal static int AllocatedPort(string line, int localPort)
    {
        var match = Allocation.Match(line);
        return match.Success && int.TryParse(match.Groups[2].Value, out var local) && local == localPort &&
            int.TryParse(match.Groups[1].Value, out var remote) && remote is >= 1 and <= 65535 ? remote : 0;
    }

    internal static ConnectionFailure? Diagnose(string line)
    {
        bool Has(string text) => line.Contains(text, StringComparison.OrdinalIgnoreCase);
        if (Has("REMOTE HOST IDENTIFICATION HAS CHANGED")) return new("服务器主机密钥已变更，请向管理员核对指纹。");
        if (Has("ssh_askpass: posix_spawn") || Has("ssh_askpass: exec("))
            return new("OpenSSH 无法启动认证程序，请更新本机 OpenSSH，或对已信任的主机使用免交互密钥。");
        if (Has("Host key verification failed")) return new("主机密钥验证失败，请核对服务器指纹。");
        if (Has("Permission denied (") || Has("authentication failed") || Has("too many authentication failures"))
            return new("SSH 认证失败，请检查用户名、密钥或密码。");
        if (Has("remote port forwarding failed") || Has("administratively prohibited"))
            return new("服务器拒绝 SSH 端口转发，请检查 sshd 转发权限。");
        if (Has("bad configuration option") || Has("bad configuration options"))
            return new("OpenSSH 配置无效，请检查本机配置与客户端版本。");
        if (Has("could not resolve hostname")) return new("无法解析服务器地址，请检查网络和 Host。", true);
        if (Has("connection refused")) return new("SSH 连接被拒绝，请检查服务器地址和端口。", true);
        return null;
    }

    internal static string RandomToken(int bytes) => Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes));
}
