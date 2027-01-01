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

    public sealed class SocksUdpAssociation : IDisposable
    {
        public SocksUdpAssociation(Socket controlSocket, IPEndPoint relayEndPoint)
        {
            ControlSocket = controlSocket;
            RelayEndPoint = relayEndPoint;
        }

        public Socket ControlSocket { get; }
        public IPEndPoint RelayEndPoint { get; }

        public void Dispose()
        {
            try { ControlSocket?.Close(); } catch { }
        }
    }

    public sealed class ProxyTestResult
    {
        public long TcpRttMs { get; set; }
        public bool UdpSupported { get; set; }
        public string UdpDetail { get; set; } = "";
    }

    /// <summary>SOCKS4/4a/5 client (TCP CONNECT + SOCKS5 UDP ASSOCIATE, optional username/password).</summary>
    public static class SocksClient
    {
        public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);
        internal const int SioUdpConnReset = unchecked((int)0x9800000C);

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

        private static async Task Socks5AuthenticateAsync(Stream s, ProxyProfile p)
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
        }

        private static async Task Socks5Async(Stream s, ProxyProfile p, string host, int port)
        {
            await Socks5AuthenticateAsync(s, p).ConfigureAwait(false);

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

        /// <summary>Opens a SOCKS5 UDP ASSOCIATE control connection and returns the relay endpoint.</summary>
        public static async Task<SocksUdpAssociation> UdpAssociateAsync(ProxyProfile proxy, CancellationToken ct)
        {
            if (proxy.Type != ProxyType.Socks5)
                throw new SocksException("SOCKS4 does not support UDP tunnelling. Use a SOCKS5 proxy.");

            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeout.CancelAfter(ConnectTimeout);
                Socket sock = null;
                try
                {
                    sock = await OpenTcpAsync(proxy.Host, proxy.Port, timeout.Token).ConfigureAwait(false);
                    var stream = new NetworkStream(sock, false);
                    IPEndPoint relayEp;
                    using (timeout.Token.Register(() => { try { sock.Close(); } catch { } }))
                    {
                        await Socks5AuthenticateAsync(stream, proxy).ConfigureAwait(false);

                        var remoteEp = (IPEndPoint)sock.RemoteEndPoint;
                        var remoteIp = remoteEp.Address;
                        if (remoteIp.IsIPv4MappedToIPv6) remoteIp = remoteIp.MapToIPv4();
                        bool ctrlV6 = remoteIp.AddressFamily == AddressFamily.InterNetworkV6;

                        byte[] req = ctrlV6 ? new byte[22] : new byte[10];
                        req[0] = 5; req[1] = 3; req[2] = 0; req[3] = ctrlV6 ? (byte)4 : (byte)1;
                        await stream.WriteAsync(req, 0, req.Length).ConfigureAwait(false);

                        var head = await ReadExactAsync(stream, 4).ConfigureAwait(false);
                        if (head[0] != 5) throw new SocksException("Proxy is not a SOCKS5 server");
                        if (head[1] != 0) throw new SocksException("Proxy refused UDP ASSOCIATE – " + Socks5Error(head[1]));

                        IPAddress bndIp;
                        switch (head[3])
                        {
                            case 1:
                                bndIp = new IPAddress(await ReadExactAsync(stream, 4).ConfigureAwait(false));
                                break;
                            case 4:
                                bndIp = new IPAddress(await ReadExactAsync(stream, 16).ConfigureAwait(false));
                                break;
                            case 3:
                                int domLen = (await ReadExactAsync(stream, 1).ConfigureAwait(false))[0];
                                var domBytes = await ReadExactAsync(stream, domLen).ConfigureAwait(false);
                                string dom = Encoding.ASCII.GetString(domBytes);
                                if (!IPAddress.TryParse(dom, out bndIp))
                                {
                                    var resolved = await Dns.GetHostAddressesAsync(dom).ConfigureAwait(false);
                                    if (resolved.Length == 0)
                                        throw new SocksException("Could not resolve UDP relay address " + dom);
                                    bndIp = null;
                                    foreach (var cand in resolved)
                                    {
                                        if (cand.AddressFamily == remoteIp.AddressFamily) { bndIp = cand; break; }
                                    }
                                    if (bndIp == null) bndIp = resolved[0];
                                }
                                break;
                            default:
                                throw new SocksException("Malformed SOCKS5 UDP ASSOCIATE reply");
                        }

                        var portBytes = await ReadExactAsync(stream, 2).ConfigureAwait(false);
                        int bndPort = (portBytes[0] << 8) | portBytes[1];
                        if (bndPort <= 0)
                            throw new SocksException("Proxy returned invalid UDP relay port (0)");

                        if (bndIp.IsIPv4MappedToIPv6) bndIp = bndIp.MapToIPv4();
                        if (bndIp.Equals(IPAddress.Any) || bndIp.Equals(IPAddress.IPv6Any))
                            bndIp = remoteIp;

                        relayEp = new IPEndPoint(bndIp, bndPort);
                    }

                    timeout.Token.ThrowIfCancellationRequested();
                    try { sock.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true); } catch { }
                    return new SocksUdpAssociation(sock, relayEp);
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

        /// <summary>Encapsulates a UDP payload in a SOCKS5 UDP request header (RFC 1928 section 7).</summary>
        public static byte[] EncodeUdpPacket(byte[] dstAddrBytes, ushort dstPort, byte[] payload, int payloadOffset, int payloadLength)
        {
            byte atyp;
            if (dstAddrBytes.Length == 4) atyp = 1;
            else if (dstAddrBytes.Length == 16) atyp = 4;
            else throw new ArgumentException("Address must be 4 (IPv4) or 16 (IPv6) bytes.", nameof(dstAddrBytes));

            int hdrLen = 4 + dstAddrBytes.Length + 2;
            var buf = new byte[hdrLen + payloadLength];
            buf[0] = 0; // RSV
            buf[1] = 0; // RSV
            buf[2] = 0; // FRAG
            buf[3] = atyp;
            Buffer.BlockCopy(dstAddrBytes, 0, buf, 4, dstAddrBytes.Length);
            buf[4 + dstAddrBytes.Length] = (byte)(dstPort >> 8);
            buf[5 + dstAddrBytes.Length] = (byte)dstPort;
            if (payloadLength > 0)
                Buffer.BlockCopy(payload, payloadOffset, buf, hdrLen, payloadLength);
            return buf;
        }

        /// <summary>Parses a SOCKS5 UDP datagram header (RFC 1928 section 7). Drops fragmented datagrams.</summary>
        public static bool TryDecodeUdpPacket(byte[] datagram, int length, out IPAddress srcAddr, out ushort srcPort, out int payloadOffset, out int payloadLength)
        {
            srcAddr = null;
            srcPort = 0;
            payloadOffset = 0;
            payloadLength = 0;

            if (datagram == null || length < 10) return false;
            if (datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0) return false; // RSV != 0 or FRAG != 0

            int pos;
            byte atyp = datagram[3];
            if (atyp == 1)
            {
                if (length < 10) return false;
                var a = new byte[4];
                Buffer.BlockCopy(datagram, 4, a, 0, 4);
                srcAddr = new IPAddress(a);
                pos = 8;
            }
            else if (atyp == 4)
            {
                if (length < 22) return false;
                var a = new byte[16];
                Buffer.BlockCopy(datagram, 4, a, 0, 16);
                srcAddr = new IPAddress(a);
                pos = 20;
            }
            else if (atyp == 3)
            {
                int domLen = datagram[4];
                if (domLen == 0 || length < 5 + domLen + 2) return false;
                string dom = Encoding.ASCII.GetString(datagram, 5, domLen);
                if (!IPAddress.TryParse(dom, out srcAddr)) return false;
                pos = 5 + domLen;
            }
            else
            {
                return false;
            }

            srcPort = (ushort)((datagram[pos] << 8) | datagram[pos + 1]);
            payloadOffset = pos + 2;
            payloadLength = length - payloadOffset;
            return true;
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

        /// <summary>Tests TCP connectivity and, for SOCKS5 proxies, probes UDP ASSOCIATE relay capability.</summary>
        public static async Task<ProxyTestResult> TestFullAsync(ProxyProfile proxy, CancellationToken ct)
        {
            long tcpMs = await TestAsync(proxy, ct).ConfigureAwait(false);
            if (proxy.Type != ProxyType.Socks5)
            {
                return new ProxyTestResult
                {
                    TcpRttMs = tcpMs,
                    UdpSupported = false,
                    UdpDetail = "TCP only (SOCKS4)",
                };
            }

            using (var udpTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                udpTimeout.CancelAfter(TimeSpan.FromSeconds(4));
                try
                {
                    using (var assoc = await UdpAssociateAsync(proxy, udpTimeout.Token).ConfigureAwait(false))
                    using (var udp = new UdpClient(assoc.RelayEndPoint.AddressFamily))
                    {
                        try { udp.Client.IOControl(SioUdpConnReset, new byte[] { 0 }, null); } catch { }
                        var dnsQuery = new byte[]
                        {
                            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01
                        };
                        var pkt = EncodeUdpPacket(new byte[] { 1, 1, 1, 1 }, 53, dnsQuery, 0, dnsQuery.Length);
                        await udp.SendAsync(pkt, pkt.Length, assoc.RelayEndPoint).ConfigureAwait(false);

                        var recvTask = udp.ReceiveAsync();
                        var done = await Task.WhenAny(recvTask, Task.Delay(3000, udpTimeout.Token)).ConfigureAwait(false);
                        if (done != recvTask)
                        {
                            return new ProxyTestResult
                            {
                                TcpRttMs = tcpMs,
                                UdpSupported = false,
                                UdpDetail = "TCP only – UDP relay timed out",
                            };
                        }

                        var res = await recvTask.ConfigureAwait(false);
                        if (TryDecodeUdpPacket(res.Buffer, res.Buffer.Length, out _, out _, out _, out _))
                        {
                            return new ProxyTestResult
                            {
                                TcpRttMs = tcpMs,
                                UdpSupported = true,
                                UdpDetail = "TCP + UDP",
                            };
                        }

                        return new ProxyTestResult
                        {
                            TcpRttMs = tcpMs,
                            UdpSupported = false,
                            UdpDetail = "TCP only – invalid UDP reply",
                        };
                    }
                }
                catch (SocksException ex)
                {
                    return new ProxyTestResult
                    {
                        TcpRttMs = tcpMs,
                        UdpSupported = false,
                        UdpDetail = "TCP only – " + ex.Message,
                    };
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    return new ProxyTestResult
                    {
                        TcpRttMs = tcpMs,
                        UdpSupported = false,
                        UdpDetail = "TCP only – UDP relay timed out",
                    };
                }
                catch (Exception ex)
                {
                    return new ProxyTestResult
                    {
                        TcpRttMs = tcpMs,
                        UdpSupported = false,
                        UdpDetail = "TCP only – " + ex.Message,
                    };
                }
            }
        }
    }
}
