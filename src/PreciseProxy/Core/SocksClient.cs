using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PreciseProxy.Core
{
    public sealed class SocksException : Exception
    {
        public SocksException(string message) : base(message) { }
    }

    /// <summary>Minimal SOCKS4/4a/5 client (CONNECT only, optional username/password).</summary>
    public static class SocksClient
    {
        public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);

        /// <summary>Connect to <paramref name="destHost"/>:<paramref name="destPort"/> through the proxy. Returns a connected socket.</summary>
        public static async Task<Socket> ConnectAsync(ProxyProfile proxy, string destHost, int destPort, CancellationToken ct)
        {
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeout.CancelAfter(ConnectTimeout);
                Socket sock = null;
                try
                {
                    sock = await OpenTcpAsync(proxy.Host, proxy.Port, timeout.Token).ConfigureAwait(false);
                    var stream = new NetworkStream(sock, false);
                    using (timeout.Token.Register(() => { try { sock.Close(); } catch { } }))
                    {
                        if (proxy.Type == ProxyType.Socks5)
                            await Socks5Async(stream, proxy, destHost, destPort).ConfigureAwait(false);
                        else
                            await Socks4Async(stream, proxy, destHost, destPort).ConfigureAwait(false);
                    }
                    timeout.Token.ThrowIfCancellationRequested();
                    return sock;
                }
                catch (Exception ex)
                {
                    try { sock?.Close(); } catch { }
                    if (timeout.IsCancellationRequested && !ct.IsCancellationRequested)
                        throw new SocksException("Timed out talking to proxy " + proxy.Endpoint);
                    if (ex is SocksException) throw;
                    if (ex is ObjectDisposedException) throw new SocksException("Proxy " + proxy.Endpoint + " closed the connection");
                    throw new SocksException("Proxy " + proxy.Endpoint + ": " + ex.Message);
                }
            }
        }

        private static async Task<Socket> OpenTcpAsync(string host, int port, CancellationToken ct)
        {
            IPAddress[] addrs;
            if (IPAddress.TryParse(host, out var ip)) addrs = new[] { ip };
            else addrs = await Dns.GetHostAddressesAsync(host).ConfigureAwait(false);
            if (addrs.Length == 0) throw new SocksException("Could not resolve proxy host " + host);

            Exception last = null;
            foreach (var a in addrs)
            {
                ct.ThrowIfCancellationRequested();
                var s = new Socket(a.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    using (ct.Register(() => { try { s.Close(); } catch { } }))
                        await Task.Factory.FromAsync(s.BeginConnect, s.EndConnect, new IPEndPoint(a, port), null).ConfigureAwait(false);
                    return s;
                }
                catch (Exception ex) { last = ex; try { s.Close(); } catch { } }
            }
            throw new SocksException("Cannot reach proxy " + host + ":" + port + " (" + (last?.Message ?? "unknown") + ")");
        }

        private static async Task Socks5Async(Stream s, ProxyProfile p, string host, int port)
        {
            bool auth = p.HasAuth;
            byte[] greet = auth ? new byte[] { 5, 2, 0, 2 } : new byte[] { 5, 1, 0 };
            await s.WriteAsync(greet, 0, greet.Length).ConfigureAwait(false);

            var resp = await ReadExactAsync(s, 2).ConfigureAwait(false);
            if (resp[0] != 5) throw new SocksException("Proxy is not a SOCKS5 server");
            if (resp[1] == 0xFF) throw new SocksException("Proxy rejected all authentication methods" + (auth ? "" : " (it probably needs a username/password)"));

            if (resp[1] == 2)
            {
                var u = Encoding.UTF8.GetBytes(p.Username ?? "");
                var pw = Encoding.UTF8.GetBytes(p.Password ?? "");
                if (u.Length > 255 || pw.Length > 255) throw new SocksException("Username or password too long");
                var msg = new byte[3 + u.Length + pw.Length];
                msg[0] = 1; msg[1] = (byte)u.Length;
                Buffer.BlockCopy(u, 0, msg, 2, u.Length);
                msg[2 + u.Length] = (byte)pw.Length;
                Buffer.BlockCopy(pw, 0, msg, 3 + u.Length, pw.Length);
                await s.WriteAsync(msg, 0, msg.Length).ConfigureAwait(false);
                var ar = await ReadExactAsync(s, 2).ConfigureAwait(false);
                if (ar[1] != 0) throw new SocksException("Proxy authentication failed (wrong username/password)");
            }
            else if (resp[1] != 0)
            {
                throw new SocksException("Proxy chose an unsupported auth method (" + resp[1] + ")");
            }

            byte[] addr;
            byte atyp;
            if (IPAddress.TryParse(host, out var ip))
            {
                if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
                addr = ip.GetAddressBytes();
                atyp = ip.AddressFamily == AddressFamily.InterNetwork ? (byte)1 : (byte)4;
            }
            else
            {
                var h = Encoding.ASCII.GetBytes(host);
                if (h.Length > 255) throw new SocksException("Hostname too long");
                addr = new byte[1 + h.Length];
                addr[0] = (byte)h.Length;
                Buffer.BlockCopy(h, 0, addr, 1, h.Length);
                atyp = 3;
            }

            var req = new byte[4 + addr.Length + 2];
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = atyp;
            Buffer.BlockCopy(addr, 0, req, 4, addr.Length);
            req[req.Length - 2] = (byte)(port >> 8);
            req[req.Length - 1] = (byte)port;
            await s.WriteAsync(req, 0, req.Length).ConfigureAwait(false);

            var head = await ReadExactAsync(s, 4).ConfigureAwait(false);
            if (head[1] != 0) throw new SocksException("Proxy refused connection to " + host + ":" + port + " – " + Socks5Error(head[1]));
            int rest;
            switch (head[3])
            {
                case 1: rest = 4 + 2; break;
                case 4: rest = 16 + 2; break;
                case 3: rest = (await ReadExactAsync(s, 1).ConfigureAwait(false))[0] + 2; break;
                default: throw new SocksException("Malformed SOCKS5 reply");
            }
            await ReadExactAsync(s, rest).ConfigureAwait(false);
        }

        private static async Task Socks4Async(Stream s, ProxyProfile p, string host, int port)
        {
            var user = Encoding.ASCII.GetBytes(p.Username ?? "");
            byte[] ip4;
            byte[] domain = null;
            if (IPAddress.TryParse(host, out var ip))
            {
                if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
                if (ip.AddressFamily != AddressFamily.InterNetwork)
                    throw new SocksException("SOCKS4 cannot carry IPv6 destinations (" + host + "). Use a SOCKS5 proxy.");
                ip4 = ip.GetAddressBytes();
            }
            else
            {
                ip4 = new byte[] { 0, 0, 0, 1 }; // SOCKS4a
                domain = Encoding.ASCII.GetBytes(host);
            }

            var len = 8 + user.Length + 1 + (domain != null ? domain.Length + 1 : 0);
            var req = new byte[len];
            req[0] = 4; req[1] = 1;
            req[2] = (byte)(port >> 8); req[3] = (byte)port;
            Buffer.BlockCopy(ip4, 0, req, 4, 4);
            Buffer.BlockCopy(user, 0, req, 8, user.Length);
            if (domain != null) Buffer.BlockCopy(domain, 0, req, 8 + user.Length + 1, domain.Length);
            await s.WriteAsync(req, 0, req.Length).ConfigureAwait(false);

            var resp = await ReadExactAsync(s, 8).ConfigureAwait(false);
            if (resp[1] != 0x5A)
                throw new SocksException("SOCKS4 proxy refused connection to " + host + ":" + port + " (code 0x" + resp[1].ToString("X2") + ")");
        }

        private static string Socks5Error(byte code)
        {
            switch (code)
            {
                case 1: return "general failure";
                case 2: return "not allowed by ruleset";
                case 3: return "network unreachable";
                case 4: return "host unreachable";
                case 5: return "connection refused";
                case 6: return "TTL expired";
                case 7: return "command not supported";
                case 8: return "address type not supported";
                default: return "error " + code;
            }
        }

        private static async Task<byte[]> ReadExactAsync(Stream s, int n)
        {
            var buf = new byte[n];
            int off = 0;
            while (off < n)
            {
                int r = await s.ReadAsync(buf, off, n - off).ConfigureAwait(false);
                if (r <= 0) throw new SocksException("Proxy closed the connection during handshake");
                off += r;
            }
            return buf;
        }

        /// <summary>Checks that the proxy works end-to-end: handshake + a tiny HTTP request. Returns round-trip ms.</summary>
        public static async Task<long> TestAsync(ProxyProfile proxy, CancellationToken ct)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            using (var sock = await ConnectAsync(proxy, "1.1.1.1", 80, ct).ConfigureAwait(false))
            using (var ns = new NetworkStream(sock, false))
            {
                var req = Encoding.ASCII.GetBytes("HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n");
                await ns.WriteAsync(req, 0, req.Length, ct).ConfigureAwait(false);
                var buf = new byte[16];
                var readTask = ns.ReadAsync(buf, 0, buf.Length, ct);
                if (await Task.WhenAny(readTask, Task.Delay(ConnectTimeout, ct)).ConfigureAwait(false) != readTask)
                    throw new SocksException("Connected, but no data came back through the proxy");
                int r = await readTask.ConfigureAwait(false);
                if (r <= 0 || Encoding.ASCII.GetString(buf, 0, r).IndexOf("HTTP", StringComparison.Ordinal) < 0)
                    throw new SocksException("Connected, but the response looked wrong");
            }
            return sw.ElapsedMilliseconds;
        }
    }
}
