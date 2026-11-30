using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace PreciseProxy.Core
{
    /// <summary>
    /// Accepts the connections the Redirector bends back into the local stack and forwards each
    /// one to its original destination through the rule's SOCKS proxy.
    /// </summary>
    internal sealed class LocalRelay : IDisposable
    {
        private readonly TunnelEngine _engine;
        private readonly NatTable _nat;
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();
        private readonly ConcurrentDictionary<Socket, byte> _live = new ConcurrentDictionary<Socket, byte>();
        private Socket _listener;

        public LocalRelay(TunnelEngine engine, NatTable nat)
        {
            _engine = engine;
            _nat = nat;
        }

        public ushort Port { get; private set; }
        public bool SupportsIPv6 { get; private set; }

        public void Start()
        {
            try
            {
                _listener = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = true };
                _listener.ExclusiveAddressUse = true;
                _listener.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
                SupportsIPv6 = true;
            }
            catch (SocketException)
            {
                // IPv6 disabled on this machine: relay IPv4 only (IPv6 traffic is then left alone).
                try { _listener?.Close(); } catch { }
                _listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
                _listener.Bind(new IPEndPoint(IPAddress.Any, 0));
                SupportsIPv6 = false;
            }
            _listener.Listen(1024);
            Port = (ushort)((IPEndPoint)_listener.LocalEndPoint).Port;
            Task.Run(AcceptLoop);
        }

        public void Dispose()
        {
            _cts.Cancel();
            try { _listener?.Close(); } catch { }
            foreach (var s in _live.Keys) Kill(s);
            _live.Clear();
        }

        private async Task AcceptLoop()
        {
            while (!_cts.IsCancellationRequested)
            {
                Socket client;
                try
                {
                    client = await Task.Factory.FromAsync(_listener.BeginAccept, _listener.EndAccept, null).ConfigureAwait(false);
                }
                catch (ObjectDisposedException) { return; }
                catch (SocketException) { if (_cts.IsCancellationRequested) return; continue; }
                var _ = HandleAsync(client);
            }
        }

        private async Task HandleAsync(Socket client)
        {
            client.NoDelay = true;
            var remote = (IPEndPoint)client.RemoteEndPoint;
            var ip = remote.Address;
            bool v6 = true;
            if (ip.IsIPv4MappedToIPv6) { ip = ip.MapToIPv4(); v6 = false; }
            else if (ip.AddressFamily == AddressFamily.InterNetwork) v6 = false;

            // Only accept connections that the Redirector actually created. This also stops anyone on
            // the LAN from using the relay port as an open proxy.
            if (!_nat.TryGet(NatTable.Key(v6, remote.Port), out var entry) || !BytesEqual(entry.OrigDstBytes, ip.GetAddressBytes()))
            {
                Kill(client);
                return;
            }

            var rule = entry.Rule;
            var proxy = _engine.GetProxy(rule.ProxyId);
            string dest = (v6 ? "[" + ip + "]" : ip.ToString()) + ":" + entry.OrigDstPort;
            string who = rule.ProcessName + " (" + entry.Pid + ")";
            if (proxy == null)
            {
                rule.Stats.Failed();
                _engine.Log(who + " → " + dest + ": proxy profile no longer exists", true);
                Kill(client);
                return;
            }

            entry.RelayActive = true;
            rule.Stats.Opened();
            _live[client] = 0;
            Socket upstream = null;
            try
            {
                upstream = await SocksClient.ConnectAsync(proxy, ip.ToString(), entry.OrigDstPort, _cts.Token).ConfigureAwait(false);
                upstream.NoDelay = true;
                _live[upstream] = 0;
                _engine.Log(who + " → " + dest + " via " + proxy.Name, false);
                await PipeAsync(client, upstream, rule.Stats).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                rule.Stats.Failed();
                Kill(client);
                if (!_cts.IsCancellationRequested) _engine.Log(who + " → " + dest + ": " + ex.Message, true);
            }
            finally
            {
                rule.Stats.Closed();
                entry.RelayActive = false;
                entry.Touch();
                _live.TryRemove(client, out _);
                CloseGracefully(client);
                if (upstream != null) { _live.TryRemove(upstream, out _); CloseGracefully(upstream); }
            }
        }

        private static async Task PipeAsync(Socket client, Socket upstream, RuleStats stats)
        {
            var up = PumpAsync(client, upstream, stats.AddUp);
            var down = PumpAsync(upstream, client, stats.AddDown);
            var first = await Task.WhenAny(up, down).ConfigureAwait(false);
            if (!await first.ConfigureAwait(false))
            {
                // A side failed (reset/abort): tear both down instead of waiting on the other half.
                Kill(client);
                Kill(upstream);
            }
            await Task.WhenAll(up, down).ConfigureAwait(false);
        }

        /// <summary>Copy one direction. Returns true on clean EOF, false on error.</summary>
        private static async Task<bool> PumpAsync(Socket from, Socket to, Action<long> count)
        {
            var buf = new byte[64 * 1024];
            try
            {
                using (var src = new NetworkStream(from, false))
                using (var dst = new NetworkStream(to, false))
                {
                    while (true)
                    {
                        int n = await src.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false);
                        if (n <= 0) break;
                        await dst.WriteAsync(buf, 0, n).ConfigureAwait(false);
                        count(n);
                    }
                }
                try { to.Shutdown(SocketShutdown.Send); } catch { }
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static void CloseGracefully(Socket s)
        {
            try { s.Close(5); } catch { }
        }

        /// <summary>Abortive close (RST) so the client fails fast instead of hanging.</summary>
        private static void Kill(Socket s)
        {
            try { s.LingerState = new LingerOption(true, 0); } catch { }
            try { s.Close(); } catch { }
        }

        private static bool BytesEqual(byte[] a, byte[] b)
        {
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }
    }
}
