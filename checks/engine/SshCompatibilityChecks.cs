using ProxyBridge;

internal static class SshCompatibilityChecks
{
    internal static async Task RunAsync(Action<bool, string> check, string? sshExecutable = null)
    {
        check(SshClient.PreferInstalled(new(7, 7), new(8, 1)) &&
            !SshClient.PreferInstalled(new(8, 1), new(9, 5)) &&
            !SshClient.PreferInstalled(new(7, 7), new(7, 9)) &&
            !SshClient.PreferInstalled(new(7, 7), null) &&
            !SshClient.PreferInstalled(null, new(9, 5)), "only switch known legacy Windows clients to a prompt-capable version");
        check(SshSession.Diagnose("ssh_askpass: posix_spawn: No such file or directory") is { Retryable: false } failure &&
            failure.Message.Contains("更新本机 OpenSSH"), "legacy SSH prompt failure gives upgrade guidance");
        const string legacy = "hostname 127.0.0.1\r\nport 22\r\n";
        check(SshClient.LegacySessionOptions(legacy).Length == 0, "pre-8.7 OpenSSH omits unsupported session options");
        check(SshClient.LegacySessionOptions(legacy + "stdinnull no\n").SequenceEqual(["StdinNull=no"]),
            "vendor backports keep supported session options");
        bool rejected = false;
        try { SshClient.LegacySessionOptions("sessiontype default\n"); }
        catch (ConnectionFailure) { rejected = true; }
        check(rejected, "invalid legacy capability output rejected");

        // Parse the actual connection arguments locally. Never open a socket or
        // evaluate the user's config, even if they have a wildcard Match exec.
        var options = new BridgeOptions("", "127.0.0.1", "probe", 22, "", "127.0.0.1", 7890);
        await using var broker = new PromptBroker(_ => Task.FromResult<string?>(null));
        var info = await SshSession.CreateStartInfoAsync(options, 34567, broker, sshExecutable);
        var args = info.ArgumentList;
        check(args.Contains("StrictHostKeyChecking=ask") && args.Contains("FingerprintHash=sha256") &&
            args.Contains("ExitOnForwardFailure=yes") && args.Contains("ForwardAgent=no") &&
            args.Contains("RemoteCommand=none") && args.Contains("PermitLocalCommand=no") &&
            !args.Any(a => a.Contains("IgnoreUnknown", StringComparison.OrdinalIgnoreCase)),
            "SSH safety settings retained without overriding IgnoreUnknown");
        var config = Path.GetTempFileName();
        try
        {
            // Using -o IgnoreUnknown on the real connection would break this file.
            File.WriteAllText(config, "IgnoreUnknown TestVendorOption\nTestVendorOption yes\n");
            var result = await SshClient.QueryAsync(info.FileName, ["-G", "-F", config, .. args]);
            check(result.Code == 0, "native ssh accepts generated command with user-defined IgnoreUnknown");
            check(SshClient.LegacySessionOptions(result.Output).All(args.Contains),
                "native ssh retains all supported session overrides");
        }
        finally { File.Delete(config); }
    }
}
