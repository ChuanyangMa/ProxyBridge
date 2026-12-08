using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace ProxyBridge;

public sealed class BridgeEngine : IDisposable
{
    private readonly object gate = new();
    private CancellationTokenSource? lifetime;
    private Task worker = Task.CompletedTask;
    private ProxyGateway? gateway;
    private int remotePort;
    private bool connected, disposed;
    private long uploaded, downloaded;

    public event Action<string>? Status;
    public Func<string, Task<bool>>? ConfirmHost { get; set; }
    public Func<string, Task<string?>>? PromptSecret { get; set; }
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
            uploaded = downloaded = 0;
            worker = Task.Run(() => SuperviseAsync(options, ready, source));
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

    private async Task SuperviseAsync(BridgeOptions options, TaskCompletionSource first, CancellationTokenSource source)
    {
        var token = source.Token;
        var attempts = 0;
        string? error = null;
        try
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                if (attempts > 0)
                {
                    Status?.Invoke($"连接中断，正在重连（{attempts}/5）…");
                    await Task.Delay(TimeSpan.FromSeconds(1 << (attempts - 1)), token).ConfigureAwait(false);
                }
                else Status?.Invoke("正在连接 SSH…");
                try
                {
                    await RunSessionAsync(options, () =>
                    {
                        attempts = 0;
                        Status?.Invoke("已连接");
                        first.TrySetResult();
                    }, token).ConfigureAwait(false);
                }
                catch (ConnectionFailure e) when (e.Retryable && first.Task.IsCompletedSuccessfully && attempts < 5)
                {
                    attempts++;
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (ConnectionFailure e) { error = e.Message; }
        catch (Win32Exception) { error = "无法启动 OpenSSH，请检查系统 SSH 客户端。"; }
        catch (Exception) { error = "无法建立代理连接，请检查本机代理与 SSH 配置。"; }
        finally
        {
            lock (gate) { connected = false; remotePort = 0; lifetime = null; }
            source.Dispose();
            Status?.Invoke(error ?? "已断开");
            if (token.IsCancellationRequested) first.TrySetCanceled(token);
            else if (error is not null) first.TrySetException(new IOException(error));
        }
    }

    private async Task RunSessionAsync(BridgeOptions options, Action ready, CancellationToken cancellation)
    {
        var username = "pb" + SshSession.RandomToken(12);
        var password = SshSession.RandomToken(32);
        var marker = "PB_" + SshSession.RandomToken(16);
        using var proxy = new ProxyGateway();
        proxy.Start(options.ProxyHost, options.ProxyPort, username, password);
        lock (gate) gateway = proxy;
        try
        {
            await using var prompts = new PromptBroker(text => SshSession.RespondAsync(text, options, ConfirmHost, PromptSecret));
            using var process = new Process { StartInfo = SshSession.CreateStartInfo(options, proxy.LocalPort, prompts) };
            cancellation.ThrowIfCancellationRequested();
            if (!process.Start()) throw new ConnectionFailure("无法启动 SSH。");
            prompts.Bind(process.Id);
            using var readers = new CancellationTokenSource();
            var allocation = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            var setup = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
            ConnectionFailure? diagnostic = null;
            int localPort = proxy.LocalPort;
            var output = ReadLinesAsync(process.StandardOutput, line =>
            {
                if (line.StartsWith(marker + ":READY:", StringComparison.Ordinal)) setup.TrySetResult(null);
                else if (line.StartsWith(marker + ":ERROR:", StringComparison.Ordinal))
                    setup.TrySetResult(line[(marker.Length + 7)..]);
            }, readers.Token);
            var errors = ReadLinesAsync(process.StandardError, line =>
            {
                int port = SshSession.AllocatedPort(line, localPort);
                if (port > 0) allocation.TrySetResult(port);
                var failure = SshSession.Diagnose(line);
                if (failure is not null && (diagnostic is null || diagnostic.Retryable)) diagnostic = failure;
            }, readers.Token);
            var exit = process.WaitForExitAsync();
            var ended = ReadExitAsync(exit, output, errors, () => diagnostic);
            Task? writing = null;
            try
            {
                var port = await DuringConnection(allocation.Task, ended, cancellation).ConfigureAwait(false);
                lock (gate) remotePort = port;
                Status?.Invoke("正在验证代理…");
                var script = RemoteSetup.Build(port, username, password, marker);
                try
                {
                    writing = SendScriptAsync(process.StandardInput.BaseStream, script, cancellation);
                    await writing.WaitAsync(TimeSpan.FromSeconds(30), cancellation).ConfigureAwait(false);
                }
                catch (IOException) { throw new ConnectionFailure("SSH 连接在配置代理时中断。", true); }
                catch (TimeoutException)
                { throw new ConnectionFailure("向服务器发送代理配置超时。", true); }
                var result = await DuringConnection(setup.Task, ended, cancellation).ConfigureAwait(false);
                if (result is not null) throw SetupFailure(result);
                cancellation.ThrowIfCancellationRequested();
                if (exit.IsCompleted) throw await ended.ConfigureAwait(false);
                lock (gate) connected = true;
                ready();
                throw await ended.WaitAsync(cancellation).ConfigureAwait(false);
            }
            finally
            {
                lock (gate) { connected = false; remotePort = 0; }
                if (writing is { IsCompleted: false }) Terminate(process);
                try { process.StandardInput.BaseStream.Close(); } catch (IOException) { }
                try { await exit.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); }
                catch (TimeoutException) { Terminate(process); }
                await readers.CancelAsync().ConfigureAwait(false);
                try { await Task.WhenAll(output, errors, writing ?? Task.CompletedTask).WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); }
                catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException or ObjectDisposedException) { }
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

    private static async Task<ConnectionFailure> ReadExitAsync(Task exit, Task output, Task errors, Func<ConnectionFailure?> diagnose)
    {
        await exit.ConfigureAwait(false);
        try { await Task.WhenAll(output, errors).WaitAsync(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false); }
        catch (TimeoutException) { }
        return diagnose() ?? new ConnectionFailure("SSH 连接已中断，请检查网络及服务器状态。", true);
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
            "代理连通性验证失败，请检查本机代理能否访问 https://example.com" or "转发连接已结束" => new(reason, true),
            _ => new("远端会话初始化失败，请检查主目录权限和网络。")
        };
    }

    public void Dispose()
    {
        lock (gate) { disposed = true; }
        StopAsync().GetAwaiter().GetResult();
    }
}
