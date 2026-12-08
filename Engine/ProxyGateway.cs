using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ProxyBridge
{
    // A loopback-only, per-connection authenticated HTTP proxy. The upstream never
    // receives our credentials. HTTP requests are framed individually: a second
    // pipelined request is never copied as opaque bytes to the upstream.
    internal sealed class ProxyGateway : IDisposable
    {
        private const int HeaderLimit = 32768;
        private const int HeaderTimeout = 15000;
        private const int IdleTimeout = 300000;
        private const long RequestBodyLimit = 8L * 1024 * 1024 * 1024;
        private static readonly Encoding WireEncoding = Encoding.Latin1;
        private readonly object lifecycle = new object();
        private Run? current;
        private bool disposed;
        public event Action<string, string>? Log;

        private sealed class Run(string host, int upstreamPort, byte[] credentialHash)
        {
            internal readonly object Gate = new object();
            internal readonly HashSet<Connection> Connections = new HashSet<Connection>();
            internal readonly TcpListener Listener = new(IPAddress.Loopback, 0);
            internal readonly string Host = host;
            internal readonly int UpstreamPort = upstreamPort;
            internal int Port;
            internal readonly byte[] CredentialHash = credentialHash;
            internal Task<IPAddress[]>? Lookup;
            internal volatile bool Stopped;
            internal long Uploaded, Downloaded;
            internal int Active;
        }

        private sealed class Connection(TcpClient client)
        {
            internal readonly TcpClient Client = client;
            internal TcpClient? Upstream;
            internal readonly object Gate = new object();
            private bool closed;
            internal bool SetUpstream(TcpClient value)
            {
                lock (Gate)
                {
                    if (closed) { value.Close(); return false; }
                    Upstream = value;
                    return true;
                }
            }
            internal void Close()
            {
                lock (Gate)
                {
                    if (closed) return;
                    closed = true;
                    if (Client != null) try { Client.Close(); } catch { }
                    if (Upstream != null) try { Upstream.Close(); } catch { }
                }
            }
        }

        private sealed class Header
        {
            internal required string StartLine;
            internal readonly List<KeyValuePair<string, string>> Fields = new List<KeyValuePair<string, string>>();
            internal string? Get(string name)
            {
                string? result = null;
                foreach (KeyValuePair<string, string> f in Fields)
                    if (String.Equals(f.Key, name, StringComparison.OrdinalIgnoreCase))
                    {
                        if (result != null) throw new InvalidDataException("Duplicate singleton header");
                        result = f.Value;
                    }
                return result;
            }
        }

        // Retains read-ahead, including binary bytes sent immediately after CONNECT.
        private sealed class Reader
        {
            private readonly NetworkStream stream;
            private readonly byte[] buffer = new byte[16384];
            private int position, length;
            internal Reader(NetworkStream value) { stream = value; }
            internal int Read(byte[] destination, int offset, int count)
            {
                if (position < length)
                {
                    int n = Math.Min(count, length - position);
                    Buffer.BlockCopy(buffer, position, destination, offset, n);
                    position += n;
                    return n;
                }
                return stream.Read(destination, offset, count);
            }
            private int Byte(Stopwatch deadline, int timeout)
            {
                if (deadline != null)
                {
                    long remaining = timeout - deadline.ElapsedMilliseconds;
                    if (remaining <= 0) throw new IOException("Header timeout");
                    stream.ReadTimeout = (int)Math.Max(1, remaining);
                }
                if (position == length)
                {
                    length = stream.Read(buffer, 0, buffer.Length);
                    position = 0;
                    if (length == 0) return -1;
                }
                return buffer[position++];
            }
            internal string Line(int limit, Stopwatch deadline, int timeout)
            {
                using (MemoryStream line = new MemoryStream())
                {
                    while (true)
                    {
                        int b = Byte(deadline, timeout);
                        if (b < 0) throw new EndOfStreamException();
                        if (b == 13)
                        {
                            if (Byte(deadline, timeout) != 10) throw new InvalidDataException("Invalid line ending");
                            return WireEncoding.GetString(line.ToArray());
                        }
                        if (b == 10 || b == 0 || line.Length >= limit) throw new InvalidDataException("Invalid or oversized line");
                        line.WriteByte((byte)b);
                    }
                }
            }
            internal Header ReadHeader()
            {
                Stopwatch clock = Stopwatch.StartNew();
                Header result = new() { StartLine = Line(8192, clock, HeaderTimeout) };
                int total = result.StartLine.Length + 2;
                while (true)
                {
                    string line = Line(HeaderLimit - total, clock, HeaderTimeout);
                    total += line.Length + 2;
                    if (total > HeaderLimit) throw new InvalidDataException("Header too large");
                    if (line.Length == 0) break;
                    result.Fields.Add(ParseField(line));
                    if (result.Fields.Count > 100) throw new InvalidDataException("Too many headers");
                }
                stream.ReadTimeout = IdleTimeout;
                return result;
            }
        }

        public int LocalPort { get { lock (lifecycle) return current == null || current.Stopped ? 0 : current.Port; } }
        public long UploadedBytes { get { var r = Snapshot(); return r == null ? 0 : Interlocked.Read(ref r.Uploaded); } }
        public long DownloadedBytes { get { var r = Snapshot(); return r == null ? 0 : Interlocked.Read(ref r.Downloaded); } }
        public int ActiveConnections { get { var r = Snapshot(); return r == null ? 0 : Volatile.Read(ref r.Active); } }
        private Run? Snapshot() { lock (lifecycle) return current; }

        public void Start(string upstreamHost, int upstreamPort, string username, string password)
        {
            upstreamHost = (upstreamHost ?? "").Trim();
            if (String.Equals(upstreamHost, "localhost", StringComparison.OrdinalIgnoreCase)) upstreamHost = "127.0.0.1";
            if (!IPAddress.TryParse(upstreamHost, out _) && (upstreamHost.Length == 0 || upstreamHost.Length > 253 || Uri.CheckHostName(upstreamHost) != UriHostNameType.Dns))
                throw new ArgumentException("上游代理地址应填写 IP、localhost 或主机名，不要填写协议、端口、路径或账号。", "upstreamHost");
            foreach (char ch in upstreamHost)
                if (Char.IsControl(ch) || Char.IsWhiteSpace(ch) || "/\\@?#".IndexOf(ch) >= 0)
                    throw new ArgumentException("上游代理主机名包含无效字符。", "upstreamHost");
            if (upstreamPort < 1 || upstreamPort > 65535) throw new ArgumentOutOfRangeException("upstreamPort");
            if (String.IsNullOrEmpty(username) || username.IndexOf(':') >= 0 || String.IsNullOrEmpty(password) ||
                username.Length > 512 || password.Length > 1024)
                throw new ArgumentException("Nonempty bounded proxy credentials are required.");
            lock (lifecycle)
            {
                if (disposed) throw new ObjectDisposedException("ProxyGateway");
                if (current != null && !current.Stopped) throw new InvalidOperationException("Gateway is already running.");
                byte[] secret = Encoding.UTF8.GetBytes(username + ":" + password);
                Run r = new(upstreamHost, upstreamPort, SHA256.HashData(secret));
                CryptographicOperations.ZeroMemory(secret);
                r.Listener.Start(64);
                r.Port = ((IPEndPoint)r.Listener.LocalEndpoint).Port;
                current = r;
                var acceptor = new Thread(() => Accept(r)) { IsBackground = true, Name = "ProxyBridge gateway" };
                acceptor.Start();
            }
            Emit("INFO", "Authenticated proxy gateway is listening on loopback.");
        }

        private void Accept(Run r)
        {
            while (!r.Stopped)
            {
                TcpClient client;
                try { client = r.Listener.AcceptTcpClient(); }
                catch (SocketException) { if (!r.Stopped) Emit("ERROR", "Gateway listener failed."); break; }
                catch (ObjectDisposedException) { break; }
                Connection c = new(client);
                lock (r.Gate)
                {
                    if (r.Stopped || r.Connections.Count >= 64) { c.Close(); continue; }
                    r.Connections.Add(c);
                    Interlocked.Increment(ref r.Active);
                }
                // Bound dedicated workers keep slow clients from starving the
                // application's shared thread pool (SSH/UI coordination uses it).
                Task.Factory.StartNew(delegate() { Handle(r, c); }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            }
        }

        private bool Authenticate(Run r, Header header)
        {
            string? value = header.Get("Proxy-Authorization");
            if (value == null || !value.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase) || value.Length > 4096) return false;
            byte[]? input = null;
            try
            {
                input = Convert.FromBase64String(value.Substring(6).Trim());
                return CryptographicOperations.FixedTimeEquals(SHA256.HashData(input), r.CredentialHash);
            }
            catch (FormatException) { return false; }
            finally { if (input != null) Array.Clear(input, 0, input.Length); }
        }

        private void Handle(Run r, Connection c)
        {
            NetworkStream? clientStream = null;
            bool responseStarted = false;
            bool upstreamStage = false;
            Task? uploadWorker = null;
            try
            {
                c.Client.NoDelay = true;
                clientStream = c.Client.GetStream();
                clientStream.ReadTimeout = HeaderTimeout; clientStream.WriteTimeout = HeaderTimeout;
                Reader client = new Reader(clientStream);
                Header request = client.ReadHeader();
                if (!Authenticate(r, request)) { Reply(clientStream, 407, "Proxy Authentication Required", true); return; }
                string[] line = request.StartLine.Split(' ');
                if (line.Length != 3 || !Token(line[0]) || (line[2] != "HTTP/1.1" && line[2] != "HTTP/1.0"))
                    throw new InvalidDataException("Invalid request line");
                string method = line[0], target = line[1];
                bool connect = method == "CONNECT";
                ValidateTarget(target, connect);
                long bodyLength; bool chunked;
                Framing(request, out bodyLength, out chunked);
                if (bodyLength > RequestBodyLimit || (connect && (bodyLength > 0 || chunked)))
                    throw new InvalidDataException("Unsupported request body");
                byte[] outbound = EncodeRequest(request, method, target, connect);
                upstreamStage = true;
                TcpClient upstream = ConnectUpstream(r, c);
                upstream.NoDelay = true;
                NetworkStream upStream = upstream.GetStream();
                upStream.ReadTimeout = HeaderTimeout; upStream.WriteTimeout = HeaderTimeout;
                Reader up = new Reader(upStream);
                Send(upStream, outbound, 0, outbound.Length, r, true);
                if (connect)
                {
                    Header response = up.ReadHeader();
                    int status = Status(response);
                    if (status < 200 || status >= 300)
                    {
                        if (status == 407) Emit("WARN", "上游代理要求身份验证；请选择可直接使用的 HTTP 代理端口。");
                        Reply(clientStream, 502, "Bad Gateway", false); return;
                    }
                    byte[] reply = EncodeResponse(response, false);
                    Send(clientStream, reply, 0, reply.Length, r, false);
                    responseStarted = true;
                    clientStream.ReadTimeout = clientStream.WriteTimeout = IdleTimeout;
                    upStream.ReadTimeout = upStream.WriteTimeout = IdleTimeout;
                    Task upload = Task.Factory.StartNew(delegate()
                    {
                        try { CopyToEnd(client, upStream, r, true); ShutdownSend(upstream); }
                        catch { c.Close(); }
                    }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                    uploadWorker = upload;
                    try { CopyToEnd(up, clientStream, r, false); ShutdownSend(c.Client); upload.Wait(); }
                    finally { c.Close(); }
                }
                else
                {
                    // Read the response concurrently to support Expect: 100-continue
                    // and an upstream rejecting a request before its body is sent.
                    upStream.WriteTimeout = IdleTimeout;
                    clientStream.WriteTimeout = IdleTimeout;
                    Task upload = Task.Factory.StartNew(delegate()
                    {
                        try
                        {
                            if (chunked) CopyChunked(client, upStream, r, true, RequestBodyLimit);
                            else if (bodyLength > 0) CopyExactly(client, upStream, bodyLength, r, true);
                        }
                        catch { c.Close(); }
                    }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                    uploadWorker = upload;
                    try
                    {
                        for (int interim = 0; ; ++interim)
                        {
                            Header response = up.ReadHeader();
                            int status = Status(response);
                            if (status == 407)
                            {
                                Emit("WARN", "上游代理要求身份验证；请选择可直接使用的 HTTP 代理端口。");
                                Reply(clientStream, 502, "Bad Gateway", false);
                                responseStarted = true;
                                break;
                            }
                            if (status == 101 || interim > 8) throw new InvalidDataException("Unsupported upgrade or response");
                            long responseLength; bool responseChunked;
                            Framing(response, out responseLength, out responseChunked);
                            byte[] reply = EncodeResponse(response, true);
                            Send(clientStream, reply, 0, reply.Length, r, false);
                            if (status < 200) continue;
                            responseStarted = true;
                            if (method != "HEAD" && status != 204 && status != 304)
                            {
                                if (responseChunked) CopyChunked(up, clientStream, r, false, Int64.MaxValue);
                                else if (responseLength >= 0) CopyExactly(up, clientStream, responseLength, r, false);
                                else CopyToEnd(up, clientStream, r, false);
                            }
                            break;
                        }
                    }
                    finally
                    {
                        // Preserve the client socket until the error handler has
                        // sent a 502 when the upstream header is malformed.
                        if (responseStarted) c.Close();
                        if (upload.IsCompleted) try { upload.Wait(); } catch { }
                    }
                }
            }
            catch (InvalidDataException)
            {
                if (!responseStarted && !r.Stopped) SafeReply(clientStream, upstreamStage ? 502 : 400, upstreamStage ? "Bad Gateway" : "Bad Request");
            }
            catch (Exception ex)
            {
                if (!(ex is IOException) && !(ex is SocketException) && !(ex is ObjectDisposedException) && !(ex is InvalidOperationException))
                    Emit("ERROR", "Gateway request failed unexpectedly.");
                if (!responseStarted && !r.Stopped) SafeReply(clientStream, upstreamStage ? 502 : 408, upstreamStage ? "Bad Gateway" : "Request Timeout");
            }
            finally
            {
                c.Close();
                if (uploadWorker != null) try { uploadWorker.Wait(2000); } catch { }
                lock (r.Gate) { r.Connections.Remove(c); Interlocked.Decrement(ref r.Active); }
            }
        }

        private static TcpClient ConnectUpstream(Run r, Connection c)
        {
            IPAddress[] addresses;
            if (IPAddress.TryParse(r.Host, out var literal)) addresses = [literal];
            else
            {
                Task<IPAddress[]> lookup;
                lock (r.Gate)
                {
                    // One lookup per gateway generation bounds outstanding DNS
                    // work even when the OS resolver is slow or cannot cancel.
                    if (r.Lookup == null) r.Lookup = Task.Factory.StartNew(delegate { return Dns.GetHostAddresses(r.Host); }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                    lookup = r.Lookup;
                }
                Stopwatch dns = Stopwatch.StartNew();
                while (!lookup.IsCompleted)
                {
                    if (r.Stopped || dns.ElapsedMilliseconds >= 10000) throw new IOException("Upstream DNS timeout or cancelled");
                    Thread.Sleep(50);
                }
                try { addresses = lookup.Result; }
                catch (AggregateException) { throw new IOException("Upstream name resolution failed"); }
            }
            Stopwatch deadline = Stopwatch.StartNew();
            foreach (IPAddress address in addresses)
            {
                if (r.Stopped || deadline.ElapsedMilliseconds >= 10000) break;
                if (address.AddressFamily != AddressFamily.InterNetwork && address.AddressFamily != AddressFamily.InterNetworkV6) continue;
                TcpClient upstream = new TcpClient(address.AddressFamily);
                if (!c.SetUpstream(upstream)) throw new IOException("Gateway stopped");
                try
                {
                    IAsyncResult pending = upstream.BeginConnect(address, r.UpstreamPort, null, null);
                    using (WaitHandle wait = pending.AsyncWaitHandle)
                    {
                        while (!wait.WaitOne(50))
                            if (r.Stopped || deadline.ElapsedMilliseconds >= 10000) throw new IOException("Upstream connection timeout or cancelled");
                        upstream.EndConnect(pending);
                    }
                    return upstream;
                }
                catch (SocketException) { upstream.Close(); }
                catch { upstream.Close(); throw; }
            }
            throw new IOException("Upstream connection failed");
        }

        private static void ValidateTarget(string target, bool connect)
        {
            foreach (char ch in target) if (ch < 33 || ch > 126) throw new InvalidDataException("Invalid target");
            if (target.IndexOf('#') >= 0 || target.IndexOf('\\') >= 0) throw new InvalidDataException("Invalid target");
            Uri? uri;
            if (connect)
            {
                if (!Uri.TryCreate("http://" + target, UriKind.Absolute, out uri) || uri.UserInfo.Length != 0 ||
                    uri.AbsolutePath != "/" || uri.Query.Length != 0 || target.EndsWith(":", StringComparison.Ordinal))
                    throw new InvalidDataException("Invalid CONNECT target");
                int separator = target.LastIndexOf(':');
                int port;
                if (separator <= 0 || !Int32.TryParse(target.Substring(separator + 1), NumberStyles.None, CultureInfo.InvariantCulture, out port) ||
                    port < 1 || port > 65535 || (target[0] == '[' && (separator < 2 || target[separator - 1] != ']')))
                    throw new InvalidDataException("CONNECT needs an explicit port");
            }
            else if (!Uri.TryCreate(target, UriKind.Absolute, out uri) || uri.Scheme != "http" || uri.UserInfo.Length != 0 || String.IsNullOrEmpty(uri.Host))
                throw new InvalidDataException("Expected absolute HTTP target");
        }

        private static bool Token(string value)
        {
            if (String.IsNullOrEmpty(value)) return false;
            foreach (char c in value)
                if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && "!#$%&'*+-.^_`|~".IndexOf(c) < 0) return false;
            return true;
        }
        private static KeyValuePair<string, string> ParseField(string line)
        {
            int colon = line.IndexOf(':');
            if (colon < 1 || !Token(line.Substring(0, colon))) throw new InvalidDataException("Invalid header name");
            string value = line.Substring(colon + 1).Trim(' ', '\t');
            foreach (char c in value) if ((c < 32 && c != '\t') || c == 127) throw new InvalidDataException("Invalid header value");
            return new KeyValuePair<string, string>(line.Substring(0, colon), value);
        }
        private static void Framing(Header header, out long length, out bool chunked)
        {
            string? cl = header.Get("Content-Length"), te = header.Get("Transfer-Encoding");
            length = -1; chunked = false;
            if (cl != null && te != null) throw new InvalidDataException("Ambiguous message framing");
            if (cl != null && (!Int64.TryParse(cl, NumberStyles.None, CultureInfo.InvariantCulture, out length) || length < 0))
                throw new InvalidDataException("Invalid content length");
            if (te != null)
            {
                if (!String.Equals(te, "chunked", StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Unsupported transfer encoding");
                chunked = true;
            }
        }
        private static HashSet<string> HopHeaders(Header header)
        {
            HashSet<string> result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, string> field in header.Fields)
                if (String.Equals(field.Key, "Connection", StringComparison.OrdinalIgnoreCase) || String.Equals(field.Key, "Proxy-Connection", StringComparison.OrdinalIgnoreCase))
                    foreach (string part in field.Value.Split(','))
                    {
                        string name = part.Trim();
                        if (!Token(name) || String.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase) || String.Equals(name, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase) || String.Equals(name, "Host", StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException("Invalid connection header");
                        result.Add(name);
                    }
            result.Add("Proxy-Authorization"); result.Add("Proxy-Authenticate"); result.Add("Proxy-Connection");
            result.Add("Connection"); result.Add("Keep-Alive"); result.Add("Upgrade"); result.Add("TE"); result.Add("Trailer");
            return result;
        }
        private static byte[] EncodeRequest(Header header, string method, string target, bool connect)
        {
            header.Get("Host"); // reject duplicate Host even though it is reconstructed
            HashSet<string> skip = HopHeaders(header); skip.Add("Host");
            StringBuilder result = new StringBuilder(method + " " + target + " HTTP/1.1\r\n");
            foreach (KeyValuePair<string, string> f in header.Fields)
                if (!skip.Contains(f.Key)) result.Append(f.Key).Append(": ").Append(f.Value).Append("\r\n");
            result.Append("Host: ").Append(connect ? target : new Uri(target).Authority).Append("\r\n");
            if (!connect) result.Append("Connection: close\r\n");
            return WireEncoding.GetBytes(result.Append("\r\n").ToString());
        }
        private static int Status(Header header)
        {
            string[] parts = header.StartLine.Split(new char[] { ' ' }, 3);
            int value;
            if (parts.Length < 2 || (parts[0] != "HTTP/1.1" && parts[0] != "HTTP/1.0") || parts[1].Length != 3 ||
                !Int32.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out value) || value < 100 || value > 599)
                throw new InvalidDataException("Invalid upstream status");
            foreach (char c in header.StartLine) if (c < 32 || c == 127) throw new InvalidDataException("Invalid upstream status");
            return value;
        }
        private static byte[] EncodeResponse(Header header, bool close)
        {
            HashSet<string> skip = HopHeaders(header);
            StringBuilder result = new StringBuilder(header.StartLine + "\r\n");
            foreach (KeyValuePair<string, string> f in header.Fields)
                if (!skip.Contains(f.Key)) result.Append(f.Key).Append(": ").Append(f.Value).Append("\r\n");
            if (close) result.Append("Connection: close\r\n");
            return WireEncoding.GetBytes(result.Append("\r\n").ToString());
        }
        private static void Send(NetworkStream stream, byte[] bytes, int offset, int count, Run r, bool upload)
        {
            stream.Write(bytes, offset, count);
            if (upload) Interlocked.Add(ref r.Uploaded, count); else Interlocked.Add(ref r.Downloaded, count);
        }
        private static void SendText(NetworkStream stream, string text, Run r, bool upload)
        {
            byte[] bytes = WireEncoding.GetBytes(text); Send(stream, bytes, 0, bytes.Length, r, upload);
        }
        private static void CopyExactly(Reader from, NetworkStream to, long count, Run r, bool upload)
        {
            byte[] buffer = new byte[32768];
            while (count > 0)
            {
                if (r.Stopped) throw new IOException("Stopped");
                int n = from.Read(buffer, 0, (int)Math.Min(buffer.Length, count));
                if (n <= 0) throw new EndOfStreamException();
                Send(to, buffer, 0, n, r, upload); count -= n;
            }
        }
        private static void CopyToEnd(Reader from, NetworkStream to, Run r, bool upload)
        {
            byte[] buffer = new byte[32768];
            while (!r.Stopped)
            {
                int n = from.Read(buffer, 0, buffer.Length);
                if (n == 0) return;
                Send(to, buffer, 0, n, r, upload);
            }
        }
        private static void CopyChunked(Reader from, NetworkStream to, Run r, bool upload, long limit)
        {
            long total = 0;
            while (true)
            {
                string line = from.Line(1024, Stopwatch.StartNew(), HeaderTimeout);
                int semicolon = line.IndexOf(';');
                string sizeText = semicolon < 0 ? line : line.Substring(0, semicolon);
                long size;
                if (sizeText.Length == 0 || sizeText.Length > 15 || !Int64.TryParse(sizeText, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out size) || size < 0 || size > limit - total)
                    throw new InvalidDataException("Invalid chunk size");
                total += size;
                if (size == 0)
                {
                    StringBuilder trailers = new StringBuilder("0\r\n");
                    int bytes = 0, fields = 0;
                    Stopwatch deadline = Stopwatch.StartNew();
                    while (true)
                    {
                        string trailer = from.Line(HeaderLimit - bytes, deadline, HeaderTimeout);
                        bytes += trailer.Length + 2;
                        if (bytes > HeaderLimit || ++fields > 100) throw new InvalidDataException("Trailers too large");
                        if (trailer.Length == 0) break;
                        KeyValuePair<string, string> field = ParseField(trailer);
                        string name = field.Key.ToLowerInvariant();
                        if (name == "proxy-authorization" || name == "proxy-authenticate") continue;
                        if (name == "host" || name == "content-length" || name == "transfer-encoding" || name == "connection" || name == "proxy-connection" || name == "trailer")
                            throw new InvalidDataException("Forbidden trailer");
                        trailers.Append(field.Key).Append(": ").Append(field.Value).Append("\r\n");
                    }
                    SendText(to, trailers.Append("\r\n").ToString(), r, upload);
                    return;
                }
                SendText(to, size.ToString("X", CultureInfo.InvariantCulture) + "\r\n", r, upload);
                CopyExactly(from, to, size, r, upload);
                if (from.Line(0, Stopwatch.StartNew(), HeaderTimeout).Length != 0) throw new InvalidDataException("Invalid chunk boundary");
                SendText(to, "\r\n", r, upload);
            }
        }
        private static void ShutdownSend(TcpClient client) { try { client.Client.Shutdown(SocketShutdown.Send); } catch { } }
        private static void Reply(NetworkStream? stream, int code, string reason, bool authenticate)
        {
            if (stream == null) return;
            byte[] bytes = Encoding.ASCII.GetBytes("HTTP/1.1 " + code.ToString(CultureInfo.InvariantCulture) + " " + reason + "\r\n" +
                (authenticate ? "Proxy-Authenticate: Basic realm=\"ProxyBridge\"\r\n" : "") + "Connection: close\r\nContent-Length: 0\r\n\r\n");
            stream.Write(bytes, 0, bytes.Length);
        }
        private static void SafeReply(NetworkStream? stream, int code, string reason) { try { Reply(stream, code, reason, false); } catch { } }
        private void Emit(string level, string text)
        {
            Action<string, string>? handler = Log;
            if (handler != null) try { handler(level, text); } catch { }
        }
        public void Stop()
        {
            Run? r;
            lock (lifecycle)
            {
                r = current;
                if (r == null || r.Stopped) return;
                r.Stopped = true;
                r.Listener.Stop();
            }
            Connection[] connections;
            lock (r.Gate) { connections = new Connection[r.Connections.Count]; r.Connections.CopyTo(connections); }
            foreach (Connection connection in connections) connection.Close();
            Emit("INFO", "Proxy gateway stopped.");
        }
        public void Dispose()
        {
            lock (lifecycle) { if (disposed) return; disposed = true; }
            Stop();
        }
    }
}
