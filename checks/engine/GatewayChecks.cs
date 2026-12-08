using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ProxyBridge;

// All traffic stays on loopback.
internal static class GatewayTests
{
    private const string User = "test-user";
    private const string Password = "test-secret-never-forward";
    private static readonly string Auth = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(User + ":" + Password));
    private static int passed;

    private sealed class FakeProxy : IDisposable
    {
        internal readonly TcpListener Listener = new TcpListener(IPAddress.Loopback, 0);
        internal readonly ManualResetEvent Completed = new ManualResetEvent(false);
        internal int Accepted;
        internal Exception? Error;
        internal TcpClient? Client;
        private volatile bool disposed;
        internal int Port { get { return ((IPEndPoint)Listener.LocalEndpoint).Port; } }
        internal FakeProxy(Action<TcpClient> handler)
        {
            Listener.Start();
            Thread worker = new Thread(delegate()
            {
                try
                {
                    Client = Listener.AcceptTcpClient();
                    Interlocked.Increment(ref Accepted);
                    Client.ReceiveTimeout = Client.SendTimeout = 4000;
                    handler(Client);
                }
                catch (Exception e) { if (!disposed) Error = e; }
                finally { if (Client != null) Client.Close(); Completed.Set(); }
            });
            worker.IsBackground = true;
            worker.Start();
        }
        internal void Done()
        {
            Check(Completed.WaitOne(5000), "fake upstream did not finish");
            if (Error != null) throw new Exception("fake upstream failed", Error);
        }
        public void Dispose()
        {
            disposed = true;
            Listener.Stop();
            if (Client != null) Client.Close();
            Completed.WaitOne(1000);
            // The event remains alive until the worker exits, including a failed assertion.
        }
    }

    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
    private static void Equal(byte[] expected, byte[] actual, string message)
    {
        Check(expected.Length == actual.Length, message + " length");
        for (int i = 0; i < expected.Length; i++) if (expected[i] != actual[i]) throw new Exception(message + " byte " + i);
    }
    private static void Wait(Func<bool> condition, string message)
    {
        Stopwatch watch = Stopwatch.StartNew();
        while (!condition()) { if (watch.ElapsedMilliseconds > 4000) throw new Exception(message); Thread.Sleep(10); }
    }
    private static TcpClient Connect(ProxyGateway gateway)
    {
        TcpClient client = new TcpClient(); client.Connect(IPAddress.Loopback, gateway.LocalPort);
        client.ReceiveTimeout = client.SendTimeout = 4000;
        return client;
    }
    private static void Text(NetworkStream stream, string text)
    {
        byte[] bytes = Encoding.ASCII.GetBytes(text); stream.Write(bytes, 0, bytes.Length);
    }
    private static string Header(NetworkStream stream)
    {
        MemoryStream bytes = new MemoryStream();
        int state = 0;
        while (state != 4)
        {
            int value = stream.ReadByte();
            if (value < 0) throw new EndOfStreamException("Missing header");
            bytes.WriteByte((byte)value);
            int expected = state == 0 || state == 2 ? 13 : 10;
            state = value == expected ? state + 1 : (value == 13 ? 1 : 0);
            Check(bytes.Length <= 40000, "oversized test header");
        }
        return Encoding.ASCII.GetString(bytes.ToArray());
    }
    private static byte[] Exactly(NetworkStream stream, int count)
    {
        byte[] bytes = new byte[count]; int offset = 0;
        while (offset < count)
        {
            int got = stream.Read(bytes, offset, count - offset);
            if (got == 0) throw new EndOfStreamException("Missing body");
            offset += got;
        }
        return bytes;
    }
    private static byte[] End(NetworkStream stream)
    {
        MemoryStream output = new MemoryStream(); byte[] buffer = new byte[8192];
        int count;
        while ((count = stream.Read(buffer, 0, buffer.Length)) > 0) output.Write(buffer, 0, count);
        return output.ToArray();
    }
    private static string Request(string method, string target)
    {
        return method + " " + target + " HTTP/1.1\r\nHost: example.test\r\nProxy-Authorization: " + Auth + "\r\n";
    }

    private static void AuthenticationRejectsBeforeUpstream()
    {
        using (FakeProxy fake = new FakeProxy(delegate(TcpClient c) { throw new Exception("Unauthenticated upstream access"); }))
        using (ProxyGateway gateway = new ProxyGateway())
        {
            gateway.Start("127.0.0.1", fake.Port, User, Password);
            string[] values = { "", "Proxy-Authorization: Basic bad!\r\n", "Proxy-Authorization: Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(User + ":wrong")) + "\r\n" };
            foreach (string value in values)
                using (TcpClient client = Connect(gateway))
                {
                    Text(client.GetStream(), "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n" + value + "\r\n");
                    string response = Header(client.GetStream());
                    Check(response.StartsWith("HTTP/1.1 407"), "missing authentication rejection");
                    Check(response.Contains("Proxy-Authenticate: Basic"), "missing challenge");
                    Check(End(client.GetStream()).Length == 0, "unexpected auth response body");
                }
            Wait(delegate { return gateway.ActiveConnections == 0; }, "auth connections leaked");
            Check(fake.Accepted == 0, "auth rejection reached upstream");
            Check(gateway.UploadedBytes == 0 && gateway.DownloadedBytes == 0, "generated responses counted as forwarded traffic");
        }
    }

    private static void ConnectBinaryAndExactStatistics()
    {
        byte[] upload = new byte[65537], greeting = new byte[8193];
        new Random(123).NextBytes(upload); new Random(321).NextBytes(greeting);
        string upstreamHeader = "", downstreamHeader;
        using (FakeProxy fake = new FakeProxy(delegate(TcpClient c)
        {
            NetworkStream stream = c.GetStream();
            upstreamHeader = Header(stream);
            Check(upstreamHeader.StartsWith("CONNECT example.test:443 HTTP/1.1"), "CONNECT target changed");
            Check(upstreamHeader.IndexOf("Proxy-Authorization", StringComparison.OrdinalIgnoreCase) < 0 && !upstreamHeader.Contains(Auth), "credentials leaked upstream");
            byte[] responseHeader = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\nX-Test: tunnel\r\n\r\n");
            byte[] together = new byte[responseHeader.Length + greeting.Length];
            Buffer.BlockCopy(responseHeader, 0, together, 0, responseHeader.Length);
            Buffer.BlockCopy(greeting, 0, together, responseHeader.Length, greeting.Length);
            stream.Write(together, 0, together.Length);
            byte[] received = Exactly(stream, upload.Length);
            Equal(upload, received, "tunnel upload");
            stream.Write(received, 0, received.Length);
            Check(stream.ReadByte() == -1, "client half-close not propagated");
        }))
        using (ProxyGateway gateway = new ProxyGateway())
        {
            gateway.Start("localhost", fake.Port, User, Password);
            using (TcpClient client = Connect(gateway))
            {
                NetworkStream clientStream = client.GetStream();
                byte[] header = Encoding.ASCII.GetBytes(Request("CONNECT", "example.test:443") + "\r\n");
                byte[] together = new byte[header.Length + upload.Length];
                Buffer.BlockCopy(header, 0, together, 0, header.Length);
                Buffer.BlockCopy(upload, 0, together, header.Length, upload.Length);
                client.GetStream().Write(together, 0, together.Length);
                downstreamHeader = Header(client.GetStream());
                Check(downstreamHeader.StartsWith("HTTP/1.1 200"), "tunnel not established");
                Wait(delegate { return gateway.ActiveConnections == 1; }, "active tunnel missing");
                Equal(greeting, Exactly(client.GetStream(), greeting.Length), "upstream read-ahead");
                Equal(upload, Exactly(client.GetStream(), upload.Length), "tunnel echo");
                client.Client.Shutdown(SocketShutdown.Send);
                Check(End(clientStream).Length == 0, "unexpected tunnel tail");
            }
            fake.Done();
            Wait(delegate { return gateway.ActiveConnections == 0; }, "tunnel leaked");
            Check(gateway.UploadedBytes == Encoding.ASCII.GetByteCount(upstreamHeader) + upload.Length, "upload statistics are not exact");
            Check(gateway.DownloadedBytes == Encoding.ASCII.GetByteCount(downstreamHeader) + greeting.Length + upload.Length, "download statistics are not exact");
        }
    }

    private static void PlainHttpClosesAndDropsPipelineCredentials()
    {
        string upstreamHeader = "", responseHeader;
        using (FakeProxy fake = new FakeProxy(delegate(TcpClient c)
        {
            NetworkStream stream = c.GetStream(); upstreamHeader = Header(stream);
            Check(upstreamHeader.Contains("Connection: close\r\n"), "upstream keepalive enabled");
            Check(upstreamHeader.Contains("Host: example.test\r\n"), "incorrect Host reconstruction");
            Check(upstreamHeader.Contains("Authorization: Bearer target-server-token\r\n"), "origin authorization incorrectly removed");
            Check(!upstreamHeader.Contains(Auth) && !upstreamHeader.Contains("X-Hop:"), "proxy credential or nominated hop header leaked");
            Equal(Encoding.ASCII.GetBytes("DATA"), Exactly(stream, 4), "POST body");
            stream.ReadTimeout = 350;
            try { int b = stream.ReadByte(); Check(b < 0, "pipelined second request leaked upstream"); }
            catch (IOException) { }
            Text(stream, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nOK");
            // Deliberately keep the upstream open: response framing must end the client.
            stream.ReadTimeout = 4000;
            Check(stream.ReadByte() == -1, "plain HTTP connection did not close");
        }))
        using (ProxyGateway gateway = new ProxyGateway())
        {
            gateway.Start("127.0.0.1", fake.Port, User, Password);
            using (TcpClient client = Connect(gateway))
            {
                Text(client.GetStream(), Request("POST", "http://example.test/upload?private=1") +
                    "Content-Length: 4\r\nAuthorization: Bearer target-server-token\r\nConnection: keep-alive, X-Hop\r\nX-Hop: remove\r\n\r\nDATA" +
                    Request("GET", "http://second.test/never-forward") + "\r\n");
                responseHeader = Header(client.GetStream());
                Check(responseHeader.Contains("Connection: close\r\n") && !responseHeader.Contains("keep-alive"), "downstream not forced closed");
                Equal(Encoding.ASCII.GetBytes("OK"), End(client.GetStream()), "plain HTTP result");
            }
            fake.Done(); Wait(delegate { return gateway.ActiveConnections == 0; }, "HTTP connection leaked");
            Check(gateway.UploadedBytes == upstreamHeader.Length + 4, "HTTP upload statistics");
            Check(gateway.DownloadedBytes == responseHeader.Length + 2, "HTTP download statistics");
        }
    }

    private static void ChunkedBodyAndTrailerCredentials()
    {
        using (FakeProxy fake = new FakeProxy(delegate(TcpClient c)
        {
            NetworkStream stream = c.GetStream(); string header = Header(stream);
            Check(header.Contains("Transfer-Encoding: chunked"), "chunk framing lost");
            string body = Encoding.ASCII.GetString(Exactly(stream, 14));
            Check(body == "4\r\nDATA\r\n0\r\n\r\n", "chunk or trailer normalization failed");
            Text(stream, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\nX-Result: yes\r\n\r\n");
        }))
        using (ProxyGateway gateway = new ProxyGateway())
        {
            gateway.Start("127.0.0.1", fake.Port, User, Password);
            using (TcpClient client = Connect(gateway))
            {
                Text(client.GetStream(), Request("POST", "http://example.test/") + "Transfer-Encoding: chunked\r\n\r\n" +
                    "4;ignored=extension\r\nDATA\r\n0\r\nProxy-Authorization: " + Auth + "\r\n\r\n" + Request("GET", "http://second.test/") + "\r\n");
                Check(Header(client.GetStream()).StartsWith("HTTP/1.1 200"), "chunk response status");
                Check(Encoding.ASCII.GetString(End(client.GetStream())) == "2\r\nOK\r\n0\r\nX-Result: yes\r\n\r\n", "chunked response failed");
            }
            fake.Done();
        }
    }

    private static void ExpectContinue()
    {
        using (FakeProxy fake = new FakeProxy(delegate(TcpClient c)
        {
            NetworkStream stream = c.GetStream();
            Check(Header(stream).Contains("Expect: 100-continue"), "expect header missing");
            Text(stream, "HTTP/1.1 100 Continue\r\n\r\n");
            Equal(Encoding.ASCII.GetBytes("DATA"), Exactly(stream, 4), "continue body");
            Text(stream, "HTTP/1.1 204 No Content\r\n\r\n");
        }))
        using (ProxyGateway gateway = new ProxyGateway())
        {
            gateway.Start("127.0.0.1", fake.Port, User, Password);
            using (TcpClient client = Connect(gateway))
            {
                Text(client.GetStream(), Request("POST", "http://example.test/") + "Content-Length: 4\r\nExpect: 100-continue\r\n\r\n");
                Check(Header(client.GetStream()).StartsWith("HTTP/1.1 100"), "continue not relayed");
                Text(client.GetStream(), "DATA");
                Check(Header(client.GetStream()).StartsWith("HTTP/1.1 204"), "final continue response");
                Check(End(client.GetStream()).Length == 0, "204 body was read");
            }
            fake.Done();
        }
    }

    private static void InvalidRequestsRejectedWithoutUpstream()
    {
        using (FakeProxy fake = new FakeProxy(delegate(TcpClient c) { throw new Exception("Invalid request reached upstream"); }))
        using (ProxyGateway gateway = new ProxyGateway())
        {
            gateway.Start("127.0.0.1", fake.Port, User, Password);
            string[] invalid = {
                Request("POST", "http://example.test/") + "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n",
                Request("POST", "http://example.test/") + "Content-Length: 2\r\nContent-Length: 2\r\n\r\n",
                Request("GET", "http://example.test/") + "Proxy-Authorization: " + Auth + "\r\n\r\n",
                Request("GET", "http://example.test/") + " folded: bad\r\n\r\n",
                Request("GET", "http://user:pass@example.test/") + "\r\n",
                Request("CONNECT", "example.test") + "\r\n",
                Request("GET", "http://example.test/") + "Connection: content-length\r\n\r\n",
                Request("GET", "http://example.test/") + "X-Huge: " + new string('a', 33000) + "\r\n\r\n"
            };
            foreach (string request in invalid)
                using (TcpClient client = Connect(gateway))
                {
                    Text(client.GetStream(), request);
                    Check(Header(client.GetStream()).StartsWith("HTTP/1.1 400"), "invalid request accepted");
                }
            Wait(delegate { return gateway.ActiveConnections == 0; }, "invalid connections leaked");
            Check(fake.Accepted == 0, "invalid traffic reached upstream");
        }
    }

    private static void UpstreamFailures()
    {
        TcpListener reserved = new TcpListener(IPAddress.Loopback, 0); reserved.Start();
        int unusedPort = ((IPEndPoint)reserved.LocalEndpoint).Port; reserved.Stop();
        using (ProxyGateway gateway = new ProxyGateway())
        {
            gateway.Start("127.0.0.1", unusedPort, User, Password);
            using (TcpClient client = Connect(gateway))
            {
                Text(client.GetStream(), Request("CONNECT", "example.test:443") + "\r\n");
                Check(Header(client.GetStream()).StartsWith("HTTP/1.1 502"), "connection refusal not mapped to 502");
            }
        }
        string[] failures = { "HTTP/1.1 407 Upstream requires authentication\r\nContent-Length: 0\r\n\r\n", "NOT-HTTP\r\n\r\n" };
        foreach (string failure in failures)
            using (FakeProxy fake = new FakeProxy(delegate(TcpClient c) { Header(c.GetStream()); Text(c.GetStream(), failure); }))
            using (ProxyGateway gateway = new ProxyGateway())
            {
                gateway.Start("127.0.0.1", fake.Port, User, Password);
                using (TcpClient client = Connect(gateway))
                {
                    Text(client.GetStream(), Request("CONNECT", "example.test:443") + "\r\n");
                    Check(Header(client.GetStream()).StartsWith("HTTP/1.1 502"), "bad CONNECT upstream response");
                }
                fake.Done();
            }
        using (FakeProxy fake = new FakeProxy(delegate(TcpClient c) { Header(c.GetStream()); Text(c.GetStream(), "NOT-HTTP\r\n\r\n"); }))
        using (ProxyGateway gateway = new ProxyGateway())
        {
            gateway.Start("127.0.0.1", fake.Port, User, Password);
            using (TcpClient client = Connect(gateway))
            {
                Text(client.GetStream(), Request("GET", "http://example.test/") + "\r\n");
                Check(Header(client.GetStream()).StartsWith("HTTP/1.1 502"), "bad plain HTTP upstream response");
            }
            fake.Done();
        }
    }

    private static void CancellationRestartAndNoSecretLogs()
    {
        List<string> logs = new List<string>();
        using (FakeProxy fake = new FakeProxy(delegate(TcpClient c)
        {
            Header(c.GetStream()); Text(c.GetStream(), "HTTP/1.1 200 Connection Established\r\n\r\n");
            try { Check(c.GetStream().ReadByte() == -1, "tunnel stop did not close upstream"); } catch (IOException) { }
        }))
        using (ProxyGateway gateway = new ProxyGateway())
        {
            gateway.Log += delegate(string level, string text) { lock (logs) logs.Add(level + text); };
            gateway.Start("127.0.0.1", fake.Port, User, Password);
            int port = gateway.LocalPort;
            using (TcpClient tunnel = Connect(gateway))
            using (TcpClient incomplete = Connect(gateway))
            {
                Text(tunnel.GetStream(), Request("CONNECT", "example.test:443") + "\r\n");
                Header(tunnel.GetStream()); Text(incomplete.GetStream(), "CONNECT ");
                Wait(delegate { return gateway.ActiveConnections == 2; }, "active sockets not tracked");
                Stopwatch clock = Stopwatch.StartNew(); gateway.Stop();
                Check(clock.ElapsedMilliseconds < 1000, "Stop blocked");
                Wait(delegate { return gateway.ActiveConnections == 0; }, "Stop leaked handlers");
                Check(gateway.LocalPort == 0, "stopped listener still advertised");
                using (TcpClient refused = new TcpClient())
                {
                    bool rejected = false; try { refused.Connect(IPAddress.Loopback, port); } catch (SocketException) { rejected = true; }
                    Check(rejected, "stopped listener still bound");
                }
            }
            fake.Done();
            gateway.Start("127.0.0.1", fake.Port, "fresh-user", "fresh-password");
            Check(gateway.UploadedBytes == 0 && gateway.DownloadedBytes == 0, "restart did not reset counters");
            using (TcpClient client = Connect(gateway))
            {
                Text(client.GetStream(), Request("CONNECT", "example.test:443") + "\r\n");
                Check(Header(client.GetStream()).StartsWith("HTTP/1.1 407"), "old credentials survived restart");
            }
            gateway.Stop(); gateway.Stop();
            lock (logs) foreach (string log in logs)
                Check(!log.Contains(Password) && !log.Contains(Auth) && !log.Contains("example.test") && !log.Contains("fresh-password"), "sensitive information logged");
        }
    }

    private static void ConcurrencyLimitAndCleanup()
    {
        using (ProxyGateway gateway = new ProxyGateway())
        {
            gateway.Start("127.0.0.1", 9, User, Password);
            List<TcpClient> clients = new List<TcpClient>();
            try
            {
                for (int i = 0; i < 64; ++i) clients.Add(Connect(gateway));
                Wait(delegate { return gateway.ActiveConnections == 64; }, "connections not registered");
                using (TcpClient excess = Connect(gateway))
                {
                    bool closed = false;
                    try { closed = excess.GetStream().ReadByte() == -1; } catch (IOException) { closed = true; }
                    Check(closed, "concurrency limit not enforced");
                }
                Check(gateway.ActiveConnections <= 64, "too many handlers");
                gateway.Stop(); Wait(delegate { return gateway.ActiveConnections == 0; }, "concurrency stop leaked sockets");
            }
            finally { foreach (TcpClient client in clients) client.Close(); }
        }
    }

    private static void ConfiguredUpstreamValidation()
    {
        foreach (string host in new string[] { "203.0.113.10", "2001:db8::1", "proxy.example.test" })
            using (ProxyGateway gateway = new ProxyGateway())
            {
                gateway.Start(host, 12345, User, Password);
                using (TcpClient client = Connect(gateway))
                {
                    Check(client.Client.RemoteEndPoint is IPEndPoint endpoint && IPAddress.IsLoopback(endpoint.Address), "gateway exposed a non-loopback listener");
                    Text(client.GetStream(), "CONNECT example.test:443 HTTP/1.1\r\n\r\n");
                    Check(Header(client.GetStream()).StartsWith("HTTP/1.1 407"), "configured remote upstream weakened authentication");
                }
            }
        foreach (string host in new string[] { "http://proxy.test", "proxy.test/path", "user@proxy.test", "proxy.test:1234", "bad\r\nhost", "" })
            using (ProxyGateway gateway = new ProxyGateway())
            {
                bool rejected = false;
                try { gateway.Start(host, 12345, User, Password); } catch (ArgumentException) { rejected = true; }
                Check(rejected, "invalid upstream host accepted");
            }
    }

    private static void HostnameUpstreamResolution()
    {
        using (FakeProxy fake = new FakeProxy(delegate(TcpClient c)
        {
            Header(c.GetStream());
            Text(c.GetStream(), "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        }))
        using (ProxyGateway gateway = new ProxyGateway())
        {
            // The final dot intentionally exercises DNS instead of the special
            // localhost mapping. This name resolves locally, without internet.
            gateway.Start("localhost.", fake.Port, User, Password);
            using (TcpClient client = Connect(gateway))
            {
                Text(client.GetStream(), Request("GET", "http://example.test/") + "\r\n");
                Check(Header(client.GetStream()).StartsWith("HTTP/1.1 200"), "hostname upstream connection failed");
                Equal(Encoding.ASCII.GetBytes("OK"), End(client.GetStream()), "hostname upstream response");
            }
            fake.Done();
        }
    }

    private static void Run(string name, Action test)
    {
        test(); ++passed; Console.WriteLine("PASS " + name);
    }
    public static int RunAll()
    {
        try
        {
            Run("Authentication rejects before upstream", AuthenticationRejectsBeforeUpstream);
            Run("CONNECT binary duplex, read-ahead, half-close, exact statistics", ConnectBinaryAndExactStatistics);
            Run("HTTP framing, origin headers, pipeline isolation, exact statistics", PlainHttpClosesAndDropsPipelineCredentials);
            Run("Chunked bodies and proxy credentials in trailers", ChunkedBodyAndTrailerCredentials);
            Run("Expect 100-continue", ExpectContinue);
            Run("Malformed, ambiguous and oversized requests", InvalidRequestsRejectedWithoutUpstream);
            Run("Connection refusal and bad upstream responses", UpstreamFailures);
            Run("Cancellation, restart, credential rotation and safe logs", CancellationRestartAndNoSecretLogs);
            Run("Connection limit and bulk cancellation", ConcurrencyLimitAndCleanup);
            Run("Configured LAN/DNS upstream validation without network access", ConfiguredUpstreamValidation);
            Run("Hostname upstream resolution and connection", HostnameUpstreamResolution);
            Console.WriteLine("All " + passed + " gateway test groups passed."); return 0;
        }
        catch (Exception e) { Console.Error.WriteLine("FAIL after " + passed + " groups: " + e); return 1; }
    }
}
