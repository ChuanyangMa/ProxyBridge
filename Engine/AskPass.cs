using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace ProxyBridge;

internal static class AskPass
{
    internal const string PipeVariable = "PROXYBRIDGE_PROMPT_PIPE";
    internal const string CapabilityVariable = "PROXYBRIDGE_PROMPT_TOKEN";
    private const int FrameLimit = 16384;

    public static bool TryRun(string[] args, out int exitCode)
    {
        exitCode = 1;
        var pipe = Environment.GetEnvironmentVariable(PipeVariable);
        if (pipe is null) return false;
        var token = Environment.GetEnvironmentVariable(CapabilityVariable);
        if (args.Length == 0 || token is null || !Regex.IsMatch(pipe, @"\Apb-[a-f0-9]{32}\z")) return true;
        try
        {
            using var client = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            client.Connect(5000);
            WriteAsync(client, token, timeout.Token).GetAwaiter().GetResult();
            WriteAsync(client, ParentProcessId().ToString(System.Globalization.CultureInfo.InvariantCulture), timeout.Token).GetAwaiter().GetResult();
            WriteAsync(client, string.Join(' ', args), timeout.Token).GetAwaiter().GetResult();
            var answer = ReadAsync(client, timeout.Token).GetAwaiter().GetResult();
            if (answer.Length == 0 || answer.IndexOfAny(['\r', '\n', '\0']) >= 0) return true;
            using var output = Console.OpenStandardOutput();
            var bytes = Encoding.UTF8.GetBytes(answer + "\n");
            try { output.Write(bytes); output.Flush(); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
            exitCode = 0;
        }
        catch (Exception e) when (e is IOException or TimeoutException or OperationCanceledException or UnauthorizedAccessException or ArgumentException)
        { Console.Error.WriteLine($"SSH prompt failed ({e.GetType().Name})."); }
        return true;
    }

    // A jump host can supply its own interactive prompts. Only the destination
    // ssh process may retrieve the password entered for that destination.
    private static int ParentProcessId()
    {
        if (!OperatingSystem.IsWindows()) return getppid();
        using var self = Process.GetCurrentProcess();
        return NtQueryInformationProcess(self.Handle, 0, out var info, Marshal.SizeOf<ProcessBasicInformation>(), out _) == 0
            ? info.Parent.ToInt32() : 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public nint ExitStatus, Peb, Affinity, Priority, Process, Parent;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(nint process, int infoClass,
        out ProcessBasicInformation info, int size, out int written);

    [DllImport("libc")]
    private static extern int getppid();

    internal static async Task<string> ReadAsync(Stream stream, CancellationToken cancellation)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, cancellation).ConfigureAwait(false);
        var size = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (size is < 0 or > FrameLimit) throw new InvalidDataException();
        var body = new byte[size];
        try
        {
            await stream.ReadExactlyAsync(body, cancellation).ConfigureAwait(false);
            return new UTF8Encoding(false, true).GetString(body);
        }
        finally { CryptographicOperations.ZeroMemory(body); }
    }

    internal static async Task WriteAsync(Stream stream, string value, CancellationToken cancellation)
    {
        int size = Encoding.UTF8.GetByteCount(value);
        if (size > FrameLimit) throw new InvalidDataException();
        var frame = new byte[4 + size];
        BinaryPrimitives.WriteInt32LittleEndian(frame, size);
        Encoding.UTF8.GetBytes(value, frame.AsSpan(4));
        try
        {
            await stream.WriteAsync(frame, cancellation).ConfigureAwait(false);
            await stream.FlushAsync(cancellation).ConfigureAwait(false);
        }
        finally { CryptographicOperations.ZeroMemory(frame); }
    }
}

internal sealed class PromptBroker : IAsyncDisposable
{
    private readonly CancellationTokenSource stopping = new();
    private readonly Func<string, Task<string?>> respond;
    private readonly NamedPipeServerStream pipe;
    private readonly Task serving;
    private readonly TaskCompletionSource<int> processId = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal string Name { get; } = "pb-" + Guid.NewGuid().ToString("N");
    internal string Capability { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    internal PromptBroker(Func<string, Task<string?>> respond)
    {
        this.respond = respond;
        pipe = new NamedPipeServerStream(Name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        serving = ServeAsync(stopping.Token);
    }

    internal void Bind(int sshProcessId) => processId.SetResult(sshProcessId);

    private async Task ServeAsync(CancellationToken cancellation)
    {
        try
        {
            while (!cancellation.IsCancellationRequested)
            {
                await pipe.WaitForConnectionAsync(cancellation).ConfigureAwait(false);
                try
                {
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
                    deadline.CancelAfter(TimeSpan.FromSeconds(5));
                    var token = await AskPass.ReadAsync(pipe, deadline.Token).ConfigureAwait(false);
                    if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(token), Encoding.UTF8.GetBytes(Capability))) continue;
                    var parent = await AskPass.ReadAsync(pipe, deadline.Token).ConfigureAwait(false);
                    var prompt = await AskPass.ReadAsync(pipe, deadline.Token).ConfigureAwait(false);
                    bool direct = int.TryParse(parent, out var pid) && pid == await processId.Task.WaitAsync(deadline.Token).ConfigureAwait(false);
                    if (!direct && !SshSession.IsTrustQuestion(prompt))
                    {
                        await AskPass.WriteAsync(pipe, "", deadline.Token).ConfigureAwait(false);
                        continue;
                    }
                    deadline.CancelAfter(TimeSpan.FromSeconds(100));
                    var answer = await respond(prompt).WaitAsync(deadline.Token).ConfigureAwait(false);
                    await AskPass.WriteAsync(pipe, answer ?? "", deadline.Token).ConfigureAwait(false);
                }
                catch (Exception e) when (e is IOException or ArgumentException or OperationCanceledException) { }
                finally { pipe.Disconnect(); }
            }
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested) { }
    }

    public async ValueTask DisposeAsync()
    {
        await stopping.CancelAsync().ConfigureAwait(false);
        try { await serving.ConfigureAwait(false); }
        finally { pipe.Dispose(); stopping.Dispose(); }
    }
}
