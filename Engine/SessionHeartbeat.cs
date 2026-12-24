using System.Diagnostics;

namespace ProxyBridge;

// Use the SSH session itself, independent of proxy traffic and external sites.
// Server-side expiry releases the lock even if sshd never reports EOF.
internal sealed class SessionHeartbeat
{
    private long lastReply;

    internal void Acknowledge() => Interlocked.Exchange(ref lastReply, Stopwatch.GetTimestamp());

    internal async Task RunAsync(Stream input, CancellationToken cancellation,
        int intervalMs = 10_000, int timeoutMs = 60_000)
    {
        byte[] ping = [(byte)'.'];
        Acknowledge(); // READY
        try
        {
            while (true)
            {
                await Task.Delay(intervalMs, cancellation).ConfigureAwait(false);
                if (Stopwatch.GetElapsedTime(Interlocked.Read(ref lastReply)).TotalMilliseconds >= timeoutMs)
                    throw new ConnectionFailure("SSH 心跳响应超时。", true);
                await input.WriteAsync(ping, cancellation).ConfigureAwait(false);
                await input.FlushAsync(cancellation).ConfigureAwait(false);
            }
        }
        catch (IOException) { throw new ConnectionFailure("SSH 心跳发送失败。", true); }
    }
}
