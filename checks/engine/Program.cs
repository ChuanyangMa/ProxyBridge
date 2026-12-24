using System.Diagnostics;
using System.Text;
using ProxyBridge;

if (AskPass.TryRun(args, out var status)) return status;
var home = Directory.CreateTempSubdirectory("pb-ssh-config-");
try
{
    var ssh = home.CreateSubdirectory(".ssh");
    var includes = ssh.CreateSubdirectory("profiles");
    var system = home.CreateSubdirectory("system");
    File.WriteAllText(Path.Combine(ssh.FullName, "config"), "Host alpha alpha-alt\nInclude profiles/*.conf\nHost * !ignored\n");
    File.WriteAllText(Path.Combine(includes.FullName, "01.conf"), "Host alpha beta\nInclude profiles/*.conf\n");
    File.WriteAllText(Path.Combine(includes.FullName, "02.conf"), "Host gamma ???\n");
    File.WriteAllText(Path.Combine(system.FullName, "ssh_config"), "Host beta delta\n");
    var hosts = HostDiscovery.ReadAliases(home.FullName, system.FullName);
    Check(hosts.SequenceEqual(["alpha", "alpha-alt", "beta", "gamma", "delta"]), "SSH aliases, globs, duplicate and recursive includes");
}
finally { home.Delete(recursive: true); }
Check(SystemProxy.ParseWindows("https=localhost:20;http=localhost:10;socks=localhost:30") == "localhost:10", "Windows protocol choice");
Check(SystemProxy.ParseWindows("socks=127.0.0.1:1080") is null && SystemProxy.ParseWindows("socks5://localhost:1080") is null, "SOCKS excluded");
Check(SystemProxy.ParseMac("HTTPEnable : 1\nHTTPProxy : ::1\nHTTPPort : 3128") == "[::1]:3128", "macOS HTTP IPv6 proxy");
Check(SystemProxy.ParseMac("HTTPEnable : 0\nHTTPProxy : 127.0.0.1\nHTTPPort : 3128") is null, "macOS disabled proxy");
var scoped = """
    __SCOPED__ : <dictionary> {
      en0 : <dictionary> {
        HTTPEnable : 0
        HTTPPort : 8080
      }
      en1 : <dictionary> {
        HTTPSEnable : 1
        HTTPSProxy : internal.example
        HTTPSPort : 8443
      }
    }
    """;
Check(SystemProxy.ParseMac("<dictionary> {\nHTTPEnable : 1\nHTTPProxy : 127.0.0.1\nHTTPPort : 3128\n" + scoped + "\n}")
    == "127.0.0.1:3128", "macOS scoped settings do not override the global proxy");
Check(SystemProxy.ParseMac("<dictionary> {\n" + scoped + "\n}") is null, "macOS scoped-only proxy is not global");
Check(SystemProxy.ParseMac("<dictionary> {\n" + scoped + "\nHTTPSEnable : 1\nHTTPSProxy : ::1\nHTTPSPort : 9999\n}")
    == "[::1]:9999", "macOS global fields after nested interfaces remain visible");
Check(SystemProxy.TryParse("http://[::1]:7890", out var host, out var proxyPort) && host == "::1" && proxyPort == 7890, "IPv6 endpoint");
Check(!SystemProxy.TryParse("http://u:p@localhost:1234", out _, out _) && !SystemProxy.TryParse("localhost:65536", out _, out _) &&
    !SystemProxy.TryParse("localhost:0", out _, out _), "credentials and invalid port rejected");
await MacLocalProxyChecks.RunAsync(Check);
if (GatewayTests.RunAll() != 0) return 1;

var options = new BridgeOptions("group", "127.0.0.1", "probe", 22, Guid.NewGuid() + "中文!", "127.0.0.1", 7890);
await SshCompatibilityChecks.RunAsync(Check, args.ElementAtOrDefault(1));
var delays = new List<int>();
for (int delay = 0; delays.Count < 9;) delays.Add(delay = BridgeEngine.NextRetryDelay(delay));
Check(delays.SequenceEqual([1, 2, 4, 8, 16, 30, 30, 30, 30]), "retry backoff remains capped beyond five failures");
using (var pipe = new MemoryStream())
{
    var heartbeat = new SessionHeartbeat();
    using var guard = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    var monitor = heartbeat.RunAsync(pipe, guard.Token, intervalMs: 20, timeoutMs: 400);
    for (int i = 0; i < 6; i++)
    {
        await Task.Delay(100);
        heartbeat.Acknowledge();
    }
    Check(!monitor.IsCompleted, "healthy idle tunnel keeps its lease");
    bool retryable = false;
    try { await monitor; }
    catch (ConnectionFailure e) { retryable = e.Retryable; }
    Check(retryable && pipe.Length > 0 && pipe.ToArray().All(b => b == '.'), "missing heartbeat replies trigger reconnect");
}
Check(!options.ToString().Contains(options.Password), "credential redaction");
Check(SshSession.AllocatedPort("Allocated port 33669 for remote forward to 127.0.0.1:8080", 8080) == 33669, "remote allocation");
Check(SshSession.AllocatedPort("Allocated port 33669 for remote forward to 127.0.0.1:8081", 8080) == 0, "target matching");
Check(await SshSession.RespondAsync("probe@jump's password:", options, null, null) is null, "jump credentials");
Check(await SshSession.RespondAsync("probe@127.0.0.1's password:", options, null, null) == options.Password, "target credentials");
Check(await SshSession.RespondAsync("Are you sure you want to continue connecting?", options, _ => Task.FromResult(true), null) is null, "unverifiable trust request");

await using (var broker = new PromptBroker(text => SshSession.RespondAsync(text, options, null, null)))
{
    broker.Bind(Environment.ProcessId);
    var info = await SshSession.CreateStartInfoAsync(options, 34567, broker);
    Check(!info.ArgumentList.Any(x => x.Contains(options.Password)) && !info.Environment.Values.Contains(options.Password), "child environment");
    info.FileName = SshSession.HelperExecutable;
    info.ArgumentList.Clear();
    info.ArgumentList.Add("probe@127.0.0.1's password:");
    var (code, answer, helperError) = await Run(info);
    if (code != 0 || answer.TrimEnd() != options.Password)
        Console.Error.WriteLine($"Helper returned {code}, {answer.Length} characters. {helperError}");
    Check(code == 0 && answer.TrimEnd() == options.Password, "native helper UTF-8 reply through private pipe");
    info.Environment[AskPass.CapabilityVariable] = "invalid";
    var (refused, empty, _) = await Run(info);
    Check(refused != 0 && empty.Length == 0, "untrusted pipe client");
}
using (var stopped = new BridgeEngine())
{
    var events = new List<BridgeStatusEvent>();
    stopped.StatusChanged += events.Add;
    var unused = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
    unused.Start();
    var port = ((System.Net.IPEndPoint)unused.LocalEndpoint).Port;
    unused.Stop();
    try { await stopped.StartAsync(options with { Alias = "", Port = port }).WaitAsync(TimeSpan.FromSeconds(20)); }
    catch (IOException) { }
    Check(!stopped.IsActive && !stopped.IsConnected && stopped.RemotePort == 0, "failed session cleanup");
    Check(events.Count > 0 && events.All(e => e.SessionId == stopped.SessionId && e.SessionId > 0) &&
        events[^1].Kind == BridgeStatusKind.Error, "failed session emits error status with session id");
    await stopped.StopAsync();
}
Check(BridgeEngine.FormatAntigravityStatus("UPDATED") is null && BridgeEngine.FormatAntigravityStatus("SWITCHING") is null,
    "remote service refresh success keeps generic connected status");
Check(BridgeEngine.FormatAntigravityStatus("ERROR:ANTIGRAVITY_UNTRUSTED_PATH") is { Kind: BridgeStatusKind.Warning } untrusted &&
    !untrusted.Message.Contains("Antigravity", StringComparison.OrdinalIgnoreCase), "remote service untrusted path warning stays generic");
Check(BridgeEngine.FormatAntigravityStatus("UNEXPECTED_RAW_LINE") is null, "unknown Antigravity output ignored");
if (args.Length == 0) return 0;

var file = Path.GetFullPath(args[0]);
var python = new ProcessStartInfo("python") { UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, StandardInputEncoding = new UTF8Encoding(false) };
python.ArgumentList.Add(file);
using var fixture = Process.Start(python)!;
await fixture.StandardInput.WriteLineAsync(options.Password);
fixture.StandardInput.Close();
var known = Path.Combine(Path.GetTempPath(), "pb-known-" + Guid.NewGuid().ToString("N"));
try
{
    options = options with { Port = int.Parse((await fixture.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(15)))!) };
    async Task<ProcessStartInfo> LoopbackSsh(BridgeOptions target, int port, PromptBroker broker)
    {
        var native = await SshSession.CreateStartInfoAsync(target, port, broker, args.ElementAtOrDefault(1));
        var nullFile = OperatingSystem.IsWindows() ? "NUL" : "/dev/null";
        var extra = new[] { "-F", nullFile, "-o", "GlobalKnownHostsFile=" + nullFile, "-o", "UserKnownHostsFile=\"" + known + "\"" };
        for (int i = 0; i < extra.Length; i++) native.ArgumentList.Insert(i, extra[i]);
        return native;
    }
    foreach (bool allow in new[] { false, true })
    {
        int confirmations = 0;
        await using var prompt = new PromptBroker(text => SshSession.RespondAsync(text, options, detail =>
        {
            Check(detail.Contains("SHA256:") && detail.Contains("127.0.0.1"), "verified native host prompt");
            confirmations++;
            return Task.FromResult(allow);
        }, null));
        var native = await LoopbackSsh(options, 34567, prompt);
        var (code, output, error) = await Run(native, prompt.Bind);
        if (confirmations != 1 || (allow && code != 0)) Console.Error.WriteLine(error);
        Check(confirmations == 1, "one decision");
        Check(allow ? code == 0 && output.Trim() == "authenticated" : code != 0 && !File.Exists(known), "native ssh trust and password");
        if (allow) Check(error.Split('\n').Any(line => SshSession.AllocatedPort(line.TrimEnd('\r'), 34567) == 40000), "native loopback port allocation");
    }
    using var engine = new BridgeEngine(LoopbackSsh);
    var reconnected = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    int connections = 0;
    engine.StatusChanged += update =>
    {
        if (update.Kind == BridgeStatusKind.Connected && ++connections == 2) reconnected.TrySetResult();
        if (update.Kind == BridgeStatusKind.Error) reconnected.TrySetException(new IOException(update.Message));
    };
    await engine.StartAsync(options).WaitAsync(TimeSpan.FromSeconds(20));
    await reconnected.Task.WaitAsync(TimeSpan.FromSeconds(35));
    Check(engine.IsConnected && engine.RemotePort == 40001, "reconnected on a fresh port after lost SSH transport");
    await engine.StopAsync().WaitAsync(TimeSpan.FromSeconds(8));
    Check(!engine.IsActive && !engine.IsConnected && engine.RemotePort == 0, "manual disconnect stops recovery");
}
finally
{
    if (!fixture.HasExited) fixture.Kill(entireProcessTree: true);
    File.Delete(known);
}
return 0;

static void Check(bool condition, string label)
{
    if (!condition) throw new InvalidOperationException("Failed: " + label);
    Console.WriteLine("PASS " + label);
}

static async Task<(int, string, string)> Run(ProcessStartInfo info, Action<int>? started = null)
{
    using var process = Process.Start(info)!;
    started?.Invoke(process.Id);
    process.StandardInput.Close();
    try
    {
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(20));
        return (process.ExitCode, await output, await error);
    }
    finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
}
