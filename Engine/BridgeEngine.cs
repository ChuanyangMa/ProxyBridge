using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace ProxyBridge;

public enum BridgeStatusKind
{
    Pending,
    Connected,
    Warning,
    Error,
    Disconnected
}

public readonly record struct BridgeStatusEvent(int SessionId, string Message, BridgeStatusKind Kind);

public sealed class BridgeEngine : IDisposable
{
    private readonly Func<BridgeOptions, int, PromptBroker, Task<ProcessStartInfo>> createSsh;
    private readonly object gate = new();
    private CancellationTokenSource? lifetime;
    private Task worker = Task.CompletedTask;
    private ProxyGateway? gateway;
    private int remotePort, sessionId;
    private bool connected, disposed;
    private long uploaded, downloaded;

    public BridgeEngine() : this((options, port, broker) => SshSession.CreateStartInfoAsync(options, port, broker)) { }

    internal BridgeEngine(Func<BridgeOptions, int, PromptBroker, Task<ProcessStartInfo>> createSsh) =>
        this.createSsh = createSsh;

    public event Action<string>? Status;
    public event Action<BridgeStatusEvent>? StatusChanged;
    public Func<string, Task<bool>>? ConfirmHost { get; set; }
    public Func<string, Task<string?>>? PromptSecret { get; set; }
    public int SessionId { get { lock (gate) return sessionId; } }
    public bool IsActive { get { lock (gate) return lifetime is not null; } }
    public bool IsConnected { get { lock (gate) return connected; } }
    public int RemotePort { get { lock (gate) return remotePort; } }
    public long UploadedBytes { get { lock (gate) return uploaded + (gateway?.UploadedBytes ?? 0); } }
    public long DownloadedBytes { get { lock (gate) return downloaded + (gateway?.DownloadedBytes ?? 0); } }

    public Task StartAsync(BridgeOptions options)
    {
        SshSession.Validate(options);
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (lifetime is not null) throw new InvalidOperationException("连接正在运行。");
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var source = lifetime = new CancellationTokenSource();
            var currentSessionId = ++sessionId;
            uploaded = downloaded = 0;
            Diagnostics.Write("engine",
                $"session={currentSessionId} start target={options} auth={(options.Password.Length > 0 ? "password" : "publickey")} proxy={options.ProxyHost}:{options.ProxyPort}");
            worker = Task.Run(() => SuperviseAsync(currentSessionId, options, ready, source));
            return ready.Task;
        }
    }

    public Task StopAsync()
    {
        lock (gate)
        {
            lifetime?.Cancel();
            return worker;
        }
    }

    private void EmitStatus(int currentSessionId, string message, BridgeStatusKind kind)
    {
        Diagnostics.Write("engine", $"session={currentSessionId} kind={kind} status={message}");
        StatusChanged?.Invoke(new BridgeStatusEvent(currentSessionId, message, kind));
        Status?.Invoke(message);
    }

    private async Task SuperviseAsync(int currentSessionId, BridgeOptions options, TaskCompletionSource first, CancellationTokenSource source)
    {
        var token = source.Token;
        // Stable only across automatic retries. Credentials and ports are
        // still regenerated on every new SSH transport.
        var marker = "PB_" + SshSession.RandomToken(16);
        int retryDelay = 0;
        string? error = null;
        try
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                if (retryDelay > 0)
                {
                    EmitStatus(currentSessionId, $"连接中断，{retryDelay} 秒后自动重连…", BridgeStatusKind.Pending);
                    await Task.Delay(TimeSpan.FromSeconds(retryDelay), token).ConfigureAwait(false);
                }
                EmitStatus(currentSessionId, retryDelay == 0 ? "正在连接 SSH…" : "正在重新连接 SSH…", BridgeStatusKind.Pending);
                try
                {
                    await RunSessionAsync(currentSessionId, options, marker, () =>
                    {
                        retryDelay = 0;
                        EmitStatus(currentSessionId, "已连接", BridgeStatusKind.Connected);
                        first.TrySetResult();
                    }, token).ConfigureAwait(false);
                }
                catch (ConnectionFailure e) when (e.Retryable && first.Task.IsCompletedSuccessfully)
                {
                    Diagnostics.Write("engine", $"session={currentSessionId} retryable_failure={e.Message}");
                    retryDelay = NextRetryDelay(retryDelay);
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (ConnectionFailure e)
        {
            Diagnostics.Write("engine", $"session={currentSessionId} connection_failure={e.Message}");
            error = e.Message;
        }
        catch (Win32Exception e)
        {
            Diagnostics.Write("engine", $"session={currentSessionId} win32_error=0x{e.NativeErrorCode:X}");
            error = "无法启动 OpenSSH，请检查系统 SSH 客户端。";
        }
        catch (Exception e)
        {
            Diagnostics.Write("engine", $"session={currentSessionId} unexpected_error={e.GetType().Name}");
            error = "无法建立代理连接，请检查本机代理与 SSH 配置。";
        }
        finally
        {
            lock (gate) { connected = false; remotePort = 0; lifetime = null; }
            source.Dispose();
            if (token.IsCancellationRequested)
            {
                EmitStatus(currentSessionId, "已断开", BridgeStatusKind.Disconnected);
                first.TrySetCanceled(token);
            }
            else if (error is not null)
            {
                EmitStatus(currentSessionId, error, BridgeStatusKind.Error);
                first.TrySetException(new IOException(error));
            }
            else
            {
                EmitStatus(currentSessionId, "已断开", BridgeStatusKind.Disconnected);
            }
        }
    }

    internal static int NextRetryDelay(int previous) => previous == 0 ? 1 : Math.Min(30, previous * 2);

    private async Task RunSessionAsync(int currentSessionId, BridgeOptions options, string marker, Action ready, CancellationToken cancellation)
    {
        var username = "pb" + SshSession.RandomToken(12);
        var password = SshSession.RandomToken(32);
        using var proxy = new ProxyGateway();
        proxy.Start(options.ProxyHost, options.ProxyPort, username, password);
        Diagnostics.Write("engine", $"session={currentSessionId} gateway_started local_port={proxy.LocalPort}");
        lock (gate) gateway = proxy;
        try
        {
            await using var prompts = new PromptBroker(text => SshSession.RespondAsync(text, options, ConfirmHost, PromptSecret));
            var startInfo = await createSsh(options, proxy.LocalPort, prompts).ConfigureAwait(false);
            using var process = new Process { StartInfo = startInfo };
            cancellation.ThrowIfCancellationRequested();
            if (!process.Start()) throw new ConnectionFailure("无法启动 SSH。");
            Diagnostics.Write("engine", $"session={currentSessionId} ssh_started pid={process.Id}");
            prompts.Bind(process.Id);
            using var readers = new CancellationTokenSource();
            var allocation = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            var setup = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var heartbeat = new SessionHeartbeat();
            ConnectionFailure? diagnostic = null;
            int localPort = proxy.LocalPort;
            var output = ReadLinesAsync(process.StandardOutput, line =>
            {
                if (line.StartsWith(marker + ":READY:", StringComparison.Ordinal)) setup.TrySetResult(null);
                else if (line == marker + ":PONG") heartbeat.Acknowledge();
                else if (line.StartsWith(marker + ":ERROR:", StringComparison.Ordinal))
                    setup.TrySetResult(line[(marker.Length + 7)..]);
                else if (line.StartsWith(marker + ":ANTIGRAVITY:", StringComparison.Ordinal))
                {
                    var raw = line[(marker.Length + 13)..].Trim();
                    Diagnostics.Write("antigravity", $"session={currentSessionId} status={raw}");
                    if (IsConnected && FormatAntigravityStatus(raw) is { } formatted)
                        EmitStatus(currentSessionId, formatted.Message, formatted.Kind);
                }
            }, readers.Token);
            var errors = ReadLinesAsync(process.StandardError, line =>
            {
                int port = SshSession.AllocatedPort(line, localPort);
                if (port > 0) allocation.TrySetResult(port);
                var failure = SshSession.Diagnose(line);
                if (failure is not null && (diagnostic is null || diagnostic.Retryable)) diagnostic = failure;
            }, readers.Token);
            var exit = process.WaitForExitAsync();
            var ended = ReadExitAsync(currentSessionId, process, exit, output, errors, () => diagnostic);
            Task? writing = null;
            Task? monitoring = null;
            try
            {
                var port = await DuringConnection(allocation.Task, ended, cancellation).ConfigureAwait(false);
                Diagnostics.Write("engine", $"session={currentSessionId} remote_port_allocated port={port}");
                lock (gate) remotePort = port;
                EmitStatus(currentSessionId, "正在验证代理…", BridgeStatusKind.Pending);
                var script = RemoteSetup.Build(port, username, password, marker);
                try
                {
                    writing = SendScriptAsync(process.StandardInput.BaseStream, script, cancellation);
                    await writing.WaitAsync(TimeSpan.FromSeconds(30), cancellation).ConfigureAwait(false);
                    Diagnostics.Write("engine", $"session={currentSessionId} remote_script_sent");
                }
                catch (IOException) { throw new ConnectionFailure("SSH 连接在配置代理时中断。", true); }
                catch (TimeoutException)
                { throw new ConnectionFailure("向服务器发送代理配置超时。", true); }
                var result = await DuringConnection(setup.Task, ended, cancellation).ConfigureAwait(false);
                if (result is not null)
                {
                    Diagnostics.Write("engine", $"session={currentSessionId} remote_setup_error={result}");
                    throw SetupFailure(result);
                }
                cancellation.ThrowIfCancellationRequested();
                if (exit.IsCompleted) throw await ended.ConfigureAwait(false);
                lock (gate) connected = true;
                ready();
                monitoring = heartbeat.RunAsync(process.StandardInput.BaseStream, readers.Token);
                var completed = await Task.WhenAny(ended, monitoring).WaitAsync(cancellation).ConfigureAwait(false);
                if (completed == monitoring) await monitoring.ConfigureAwait(false);
                throw await ended.ConfigureAwait(false);
            }
            finally
            {
                lock (gate) { connected = false; remotePort = 0; }
                await readers.CancelAsync().ConfigureAwait(false);
                if (writing is { IsCompleted: false }) Terminate(process);
                try { process.StandardInput.BaseStream.Close(); } catch (IOException) { }
                try { await exit.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); }
                catch (TimeoutException) { Terminate(process); }
                try { await Task.WhenAll(output, errors, writing ?? Task.CompletedTask, monitoring ?? Task.CompletedTask)
                        .WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); }
                catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException or ObjectDisposedException or ConnectionFailure) { }
            }
        }
        finally
        {
            proxy.Stop();
            lock (gate)
            {
                uploaded += proxy.UploadedBytes;
                downloaded += proxy.DownloadedBytes;
                gateway = null;
            }
        }
    }

    private static void Terminate(Process process)
    {
        try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
    }

    private static async Task SendScriptAsync(Stream input, string script, CancellationToken token)
    {
        var bytes = Encoding.UTF8.GetBytes(script);
        try
        {
            await input.WriteAsync(bytes, token).ConfigureAwait(false);
            await input.FlushAsync(token).ConfigureAwait(false);
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
    }

    private static async Task<T> DuringConnection<T>(Task<T> signal, Task<ConnectionFailure> ended, CancellationToken token)
    {
        try
        {
            await Task.WhenAny(signal, ended).WaitAsync(TimeSpan.FromMinutes(2), token).ConfigureAwait(false);
            if (signal.IsCompleted) return await signal.ConfigureAwait(false);
            throw await ended.ConfigureAwait(false);
        }
        catch (TimeoutException) { throw new ConnectionFailure("SSH 认证或代理验证超时。", true); }
    }

    private static async Task ReadLinesAsync(StreamReader reader, Action<string> consume, CancellationToken token)
    {
        try
        {
            while (await reader.ReadLineAsync(token).ConfigureAwait(false) is { } line) consume(line);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (IOException) { }
    }

    private static async Task<ConnectionFailure> ReadExitAsync(
        int currentSessionId, Process process, Task exit, Task output, Task errors, Func<ConnectionFailure?> diagnose)
    {
        await exit.ConfigureAwait(false);
        try { await Task.WhenAll(output, errors).WaitAsync(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false); }
        catch (TimeoutException) { }
        var failure = diagnose();
        int? exitCode = null;
        try { exitCode = process.ExitCode; } catch (InvalidOperationException) { }
        Diagnostics.Write("engine", $"session={currentSessionId} ssh_exited code={exitCode} diagnosed={failure?.Message ?? "none"}");
        return failure ?? new ConnectionFailure("SSH 连接已中断，请检查网络及服务器状态。", true);
    }

    internal static (string Message, BridgeStatusKind Kind)? FormatAntigravityStatus(string raw)
    {
        return raw switch
        {
            "SWITCHING" or "UPDATED" or "CURRENT" or "UNSUPPORTED" => null,
            "ERROR:ANTIGRAVITY_UNTRUSTED_PATH" => ("已连接，部分远端后台服务未刷新：目录权限不安全", BridgeStatusKind.Warning),
            "ERROR:ANTIGRAVITY_HOST_MISMATCH" => ("已连接，部分远端后台服务未刷新：服务记录属于其他主机", BridgeStatusKind.Warning),
            "ERROR:ANTIGRAVITY_OWNER_MISMATCH" => ("已连接，部分远端后台服务未刷新：服务进程不属于当前用户", BridgeStatusKind.Warning),
            "ERROR:ANTIGRAVITY_LOG_CHANGED" or "ERROR:ANTIGRAVITY_ROOT_UNVERIFIED" =>
                ("已连接，部分远端后台服务未刷新：服务目录或日志权限未通过校验", BridgeStatusKind.Warning),
            "ERROR:ANTIGRAVITY_DID_NOT_EXIT" or "ERROR:ANTIGRAVITY_START_FAILED" or
            "ERROR:ANTIGRAVITY_START_UNCONFIRMED" or "ERROR:ANTIGRAVITY_REPLACEMENT_RUNNING" =>
                ("已连接，部分远端后台服务重启未完成，请手动重连", BridgeStatusKind.Warning),
            "UNKNOWN" => ("已连接，部分远端后台服务未自动刷新（可手动重连）", BridgeStatusKind.Warning),
            _ when raw.StartsWith("ERROR:ANTIGRAVITY_", StringComparison.Ordinal) =>
                ("已连接，部分远端后台服务未自动刷新（请查看日志或手动重连）", BridgeStatusKind.Warning),
            _ => null
        };
    }

    private static ConnectionFailure SetupFailure(string reason)
    {
        return reason switch
        {
            "服务器需要 Python 3.8 或更高版本" or "服务器需要 Linux 和 Python 3.8 或更高版本" or
            "服务器需要安装 curl" or "转发端口未独占绑定到 127.0.0.1，请检查 sshd 的 GatewayPorts" or
            "配置路径指向其他目录，请检查主目录中的符号链接" or "配置路径权限不安全，请检查文件的所有者和写权限" or
            "ProxyBridge 用户配置目录需要由本人拥有且权限为 700" or "ProxyBridge 配置文件的符号链接无效" or
            "ProxyBridge 用户文件需要由本人拥有且权限为 600" or "主目录需要由本人拥有且不对其他用户开放写权限" or
            "此服务器账号已有活动连接，请先断开原连接" or "此账号仍有旧代理会话，请先断开原连接" => new(reason),
            "代理连通性验证失败，请检查本机代理能否访问 https://example.com" or "转发连接已结束" or
            "等待旧连接释放超时" or "代理连通性验证超时" => new(reason, true),
            _ => new("远端会话初始化失败，请检查主目录权限和网络。")
        };
    }

    public void Dispose()
    {
        lock (gate) { disposed = true; }
        StopAsync().GetAwaiter().GetResult();
    }
}
