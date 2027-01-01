using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace PreciseProxy.Core
{
    /// <summary>
    /// Manages SOCKS5 UDP ASSOCIATE sessions for tunnelled processes and injects received
    /// datagrams back into the local stack via WinDivert.
    /// </summary>
    internal sealed class UdpRelay : IDisposable
    {
        private const int MaxPendingPackets = 32;
        private const int UnsupportedCooldownMs = 60000;
        private const int TransientCooldownMs = 10000;

        private readonly TunnelEngine _engine;
        private readonly Func<byte[], int, bool, uint, uint, bool> _injectInbound;
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();
        private readonly ConcurrentDictionary<SessionKey, UdpSession> _sessions = new ConcurrentDictionary<SessionKey, UdpSession>();
        private readonly ConcurrentDictionary<int, byte> _ownPorts = new ConcurrentDictionary<int, byte>();
        private readonly ConcurrentDictionary<CooldownKey, int> _cooldowns = new ConcurrentDictionary<CooldownKey, int>();
        private static int _ipIdCounter;
        private volatile bool _disposed;

        public UdpRelay(TunnelEngine engine, Func<byte[], int, bool, uint, uint, bool> injectInbound)
        {
            _engine = engine;
            _injectInbound = injectInbound ?? throw new ArgumentNullException(nameof(injectInbound));
        }

        private readonly struct SessionKey : IEquatable<SessionKey>
        {
            public readonly bool V6;
            public readonly ushort ClientPort;
            public readonly Guid RuleId;

            public SessionKey(bool v6, ushort clientPort, Guid ruleId)
            {
                V6 = v6;
                ClientPort = clientPort;
                RuleId = ruleId;
            }

            public bool Equals(SessionKey other) => V6 == other.V6 && ClientPort == other.ClientPort && RuleId == other.RuleId;
            public override bool Equals(object obj) => obj is SessionKey other && Equals(other);

            public override int GetHashCode()
            {
                unchecked
                {
                    int h = V6 ? 17 : 31;
                    h = h * 397 ^ ClientPort;
                    h = h * 397 ^ RuleId.GetHashCode();
                    return h;
                }
            }
        }

        private readonly struct CooldownKey : IEquatable<CooldownKey>
        {
            public readonly Guid RuleId;
            public readonly Guid ProxyId;

            public CooldownKey(Guid ruleId, Guid proxyId)
            {
                RuleId = ruleId;
                ProxyId = proxyId;
            }

            public bool Equals(CooldownKey other) => RuleId == other.RuleId && ProxyId == other.ProxyId;
            public override bool Equals(object obj) => obj is CooldownKey other && Equals(other);
            public override int GetHashCode() => unchecked(RuleId.GetHashCode() * 397 ^ ProxyId.GetHashCode());
        }

        private sealed class PendingDatagram
        {
            public byte[] DstIp;
            public ushort DstPort;
            public byte[] Payload;
        }

        private enum SessionState
        {
            Connecting = 0,
            Ready = 1,
            Closed = 2,
        }

        private sealed class UdpSession
        {
            private readonly UdpRelay _owner;
            private readonly object _gate = new object();
            private readonly Queue<PendingDatagram> _pending = new Queue<PendingDatagram>();
            private readonly byte[] _pktBuf = new byte[65536];

            private SessionState _state = SessionState.Connecting;
            private SocksUdpAssociation _assoc;
            private UdpClient _udp;
            private bool _ownPortRegistered;
            private int _ownPortKey;
            private int _openedCounted;
            private int _closed;
            private int _lastActivity;

            public readonly SessionKey Key;
            public readonly bool V6;
            public readonly ushort ClientPort;
            public readonly TunnelRule Rule;
            public readonly int Pid;

            public volatile byte[] ClientIp;
            public uint IfIdx;
            public uint SubIfIdx;

            public UdpSession(UdpRelay owner, SessionKey key, byte[] clientIp, uint ifIdx, uint subIfIdx, TunnelRule rule, int pid)
            {
                _owner = owner;
                Key = key;
                V6 = key.V6;
                ClientPort = key.ClientPort;
                ClientIp = clientIp;
                IfIdx = ifIdx;
                SubIfIdx = subIfIdx;
                Rule = rule;
                Pid = pid;
                Touch();
            }

            public bool IsClosed => Volatile.Read(ref _closed) != 0;
            public int IdleMs => unchecked(Environment.TickCount - Volatile.Read(ref _lastActivity));
            public void Touch() => Volatile.Write(ref _lastActivity, Environment.TickCount);

            public void UpdateRoute(byte[] clientIp, uint ifIdx, uint subIfIdx)
            {
                ClientIp = clientIp;
                Volatile.Write(ref IfIdx, ifIdx);
                Volatile.Write(ref SubIfIdx, subIfIdx);
                Touch();
            }

            public void SendOrQueue(byte[] dstIp, ushort dstPort, byte[] payload)
            {
                UdpClient udp = null;
                IPEndPoint relayEp = null;
                bool dropped = false;

                lock (_gate)
                {
                    if (_state == SessionState.Closed)
                    {
                        dropped = true;
                    }
                    else if (_state == SessionState.Connecting)
                    {
                        if (_pending.Count >= MaxPendingPackets)
                        {
                            _pending.Dequeue();
                            dropped = true;
                        }
                        _pending.Enqueue(new PendingDatagram { DstIp = dstIp, DstPort = dstPort, Payload = payload });
                    }
                    else
                    {
                        udp = _udp;
                        relayEp = _assoc?.RelayEndPoint;
                    }
                }

                if (dropped) Rule.Stats.UdpDropped();
                if (udp != null && relayEp != null)
                {
                    SendRaw(udp, relayEp, dstIp, dstPort, payload);
                }
            }

            private void SendRaw(UdpClient udp, IPEndPoint relayEp, byte[] dstIp, ushort dstPort, byte[] payload)
            {
                try
                {
                    var enc = SocksClient.EncodeUdpPacket(dstIp, dstPort, payload, 0, payload.Length);
                    udp.Send(enc, enc.Length, relayEp);
                    Rule.Stats.UdpSent(payload.Length);
                }
                catch
                {
                    Rule.Stats.UdpDropped();
                    Close();
                }
            }

            public async Task EstablishAsync(ProxyProfile proxy)
            {
                string who = Rule.ProcessName + " (" + Pid + ")";
                SocksUdpAssociation assoc = null;
                UdpClient udp = null;

                try
                {
                    assoc = await SocksClient.UdpAssociateAsync(proxy, _owner._cts.Token).ConfigureAwait(false);
                    if (IsClosed || _owner._disposed)
                    {
                        assoc.Dispose();
                        Close();
                        return;
                    }

                    bool isRelayV6 = assoc.RelayEndPoint.AddressFamily == AddressFamily.InterNetworkV6;
                    udp = new UdpClient(new IPEndPoint(isRelayV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
                    try { udp.Client.IOControl(SocksClient.SioUdpConnReset, new byte[] { 0 }, null); } catch { }
                    try
                    {
                        udp.Client.SendBufferSize = 512 * 1024;
                        udp.Client.ReceiveBufferSize = 512 * 1024;
                    }
                    catch { }

                    ushort localPort = (ushort)((IPEndPoint)udp.Client.LocalEndPoint).Port;
                    int ownKey = NatTable.Key(isRelayV6, localPort);
                    _owner._ownPorts[ownKey] = 0;

                    List<PendingDatagram> flush = null;
                    lock (_gate)
                    {
                        if (_state == SessionState.Closed)
                        {
                            _owner._ownPorts.TryRemove(ownKey, out _);
                            try { udp.Close(); } catch { }
                            assoc.Dispose();
                            return;
                        }

                        _assoc = assoc;
                        _udp = udp;
                        _ownPortKey = ownKey;
                        _ownPortRegistered = true;
                        _state = SessionState.Ready;
                        if (_pending.Count > 0)
                        {
                            flush = new List<PendingDatagram>(_pending);
                            _pending.Clear();
                        }
                    }

                    if (Interlocked.Exchange(ref _openedCounted, 1) == 0)
                        Rule.Stats.UdpSessionOpened();

                    _owner._engine.Log(who + " UDP associated via " + proxy.Name, false);

                    if (flush != null)
                    {
                        foreach (var d in flush)
                        {
                            if (IsClosed) { Rule.Stats.UdpDropped(); continue; }
                            SendRaw(udp, assoc.RelayEndPoint, d.DstIp, d.DstPort, d.Payload);
                        }
                    }

                    _ = MonitorControlAsync(assoc.ControlSocket);
                    _ = ReceiveLoopAsync(udp);
                }
                catch (Exception ex)
                {
                    try { udp?.Close(); } catch { }
                    try { assoc?.Dispose(); } catch { }

                    if (!_owner._disposed && !IsClosed)
                    {
                        bool permanent = proxy.Type != ProxyType.Socks5 ||
                                         ex.Message.IndexOf("command not supported", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                         ex.Message.IndexOf("not allowed by ruleset", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                         ex.Message.IndexOf("authentication failed", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                         ex.Message.IndexOf("does not support UDP", StringComparison.OrdinalIgnoreCase) >= 0;
                        int cooldownMs = permanent ? UnsupportedCooldownMs : TransientCooldownMs;
                        _owner.SetCooldown(new CooldownKey(Rule.Id, proxy.Id), cooldownMs);
                        _owner._engine.Log(who + " UDP blocked (fail-closed): " + ex.Message, true);
                    }

                    Close();
                }
            }

            private async Task MonitorControlAsync(Socket ctrl)
            {
                var buf = new byte[1];
                try
                {
                    using (var ns = new NetworkStream(ctrl, false))
                    {
                        while (!IsClosed && !_owner._cts.IsCancellationRequested)
                        {
                            int n = await ns.ReadAsync(buf, 0, 1, _owner._cts.Token).ConfigureAwait(false);
                            if (n <= 0) break;
                        }
                    }
                }
                catch { }
                finally
                {
                    Close();
                }
            }

            private async Task ReceiveLoopAsync(UdpClient udp)
            {
                try
                {
                    while (!IsClosed && !_owner._cts.IsCancellationRequested)
                    {
                        UdpReceiveResult res = await udp.ReceiveAsync().ConfigureAwait(false);
                        var buf = res.Buffer;
                        if (!SocksClient.TryDecodeUdpPacket(buf, buf.Length, out IPAddress srcAddr, out ushort srcPort, out int payloadOff, out int payloadLen))
                            continue;

                        if (!V6 && srcAddr.IsIPv4MappedToIPv6) srcAddr = srcAddr.MapToIPv4();
                        bool srcV6 = srcAddr.AddressFamily == AddressFamily.InterNetworkV6;
                        if (srcV6 != V6) continue;

                        byte[] srcBytes = srcAddr.GetAddressBytes();
                        byte[] dstBytes = ClientIp;
                        if (dstBytes == null || dstBytes.Length != srcBytes.Length) continue;

                        int totalLen = BuildInboundUdpPacket(_pktBuf, V6, srcBytes, srcPort, dstBytes, ClientPort, buf, payloadOff, payloadLen);
                        if (totalLen <= 0) continue;

                        if (_owner._injectInbound(_pktBuf, totalLen, V6, Volatile.Read(ref IfIdx), Volatile.Read(ref SubIfIdx)))
                        {
                            Touch();
                            Rule.Stats.UdpReceived(payloadLen);
                        }
                    }
                }
                catch (ObjectDisposedException) { }
                catch (SocketException) { }
                catch { }
                finally
                {
                    Close();
                }
            }

            public void Close()
            {
                if (Interlocked.Exchange(ref _closed, 1) != 0) return;

                int droppedPending;
                UdpClient udp;
                SocksUdpAssociation assoc;
                bool hadOwnPort;
                int ownKey;

                lock (_gate)
                {
                    _state = SessionState.Closed;
                    droppedPending = _pending.Count;
                    _pending.Clear();
                    udp = _udp;
                    _udp = null;
                    assoc = _assoc;
                    _assoc = null;
                    hadOwnPort = _ownPortRegistered;
                    ownKey = _ownPortKey;
                    _ownPortRegistered = false;
                }

                for (int i = 0; i < droppedPending; i++) Rule.Stats.UdpDropped();
                if (hadOwnPort) _owner._ownPorts.TryRemove(ownKey, out _);
                try { udp?.Close(); } catch { }
                try { assoc?.Dispose(); } catch { }

                if (Interlocked.Exchange(ref _openedCounted, 0) == 1)
                    Rule.Stats.UdpSessionClosed();

                var coll = (ICollection<KeyValuePair<SessionKey, UdpSession>>)_owner._sessions;
                coll.Remove(new KeyValuePair<SessionKey, UdpSession>(Key, this));
            }
        }

        public bool IsOwnPort(bool v6, ushort port) => _ownPorts.ContainsKey(NatTable.Key(v6, port));

        public void HandleOutbound(bool v6, byte[] clientIp, ushort clientPort, byte[] dstIp, ushort dstPort,
                                   byte[] payload, uint ifIdx, uint subIfIdx, TunnelRule rule, int pid)
        {
            if (_disposed)
            {
                rule.Stats.UdpDropped();
                return;
            }

            var proxy = _engine.GetProxy(rule.ProxyId);
            if (proxy == null)
            {
                rule.Stats.UdpDropped();
                return;
            }

            var ck = new CooldownKey(rule.Id, proxy.Id);
            if (IsInCooldown(ck))
            {
                rule.Stats.UdpDropped();
                return;
            }

            if (proxy.Type != ProxyType.Socks5)
            {
                SetCooldown(ck, UnsupportedCooldownMs);
                _engine.Log(rule.ProcessName + " (" + pid + ") UDP blocked: SOCKS4 proxy " + proxy.Name + " does not support UDP", true);
                rule.Stats.UdpDropped();
                return;
            }

            var key = new SessionKey(v6, clientPort, rule.Id);
            bool created = false;
            UdpSession session;
            while (true)
            {
                if (_sessions.TryGetValue(key, out session) && !session.IsClosed)
                {
                    session.UpdateRoute(clientIp, ifIdx, subIfIdx);
                    break;
                }

                var fresh = new UdpSession(this, key, clientIp, ifIdx, subIfIdx, rule, pid);
                if (session != null)
                {
                    var coll = (ICollection<KeyValuePair<SessionKey, UdpSession>>)_sessions;
                    coll.Remove(new KeyValuePair<SessionKey, UdpSession>(key, session));
                }
                if (_sessions.TryAdd(key, fresh))
                {
                    session = fresh;
                    created = true;
                    break;
                }
            }

            session.SendOrQueue(dstIp, dstPort, payload);
            if (created)
            {
                _ = session.EstablishAsync(proxy);
            }
        }

        private bool IsInCooldown(CooldownKey key)
        {
            if (!_cooldowns.TryGetValue(key, out int until)) return false;
            if (unchecked(Environment.TickCount - until) < 0) return true;
            _cooldowns.TryRemove(key, out _);
            return false;
        }

        private void SetCooldown(CooldownKey key, int durationMs)
        {
            _cooldowns[key] = unchecked(Environment.TickCount + durationMs);
        }

        public void OnProxiesUpdated() => _cooldowns.Clear();

        public void Sweep(int idleMs)
        {
            foreach (var kv in _sessions)
            {
                if (kv.Value.IdleMs > idleMs)
                    kv.Value.Close();
            }
        }

        public void CloseSessionsForRule(Guid ruleId)
        {
            foreach (var kv in _sessions)
            {
                if (kv.Key.RuleId == ruleId)
                    kv.Value.Close();
            }
            foreach (var ck in _cooldowns.Keys)
            {
                if (ck.RuleId == ruleId)
                    _cooldowns.TryRemove(ck, out _);
            }
        }

        public void Dispose()
        {
            _disposed = true;
            _cts.Cancel();
            foreach (var kv in _sessions)
                kv.Value.Close();
            _sessions.Clear();
            _ownPorts.Clear();
            _cooldowns.Clear();
            _cts.Dispose();
        }

        /// <summary>
        /// Builds a raw IPv4 or IPv6 + UDP packet in <paramref name="buf"/> with checksum fields zeroed
        /// (ready for WinDivertHelperCalcChecksums). Returns total packet length, or 0 if oversized.
        /// </summary>
        internal static int BuildInboundUdpPacket(byte[] buf, bool v6, byte[] srcIp, ushort srcPort,
                                                  byte[] dstIp, ushort dstPort, byte[] payload, int payloadOffset, int payloadLength)
        {
            if (buf == null || payloadLength < 0) return 0;
            int udpLen = 8 + payloadLength;
            if (udpLen > 0xFFFF) return 0;

            int ipHdrLen = v6 ? 40 : 20;
            int totalLen = ipHdrLen + udpLen;
            if (totalLen > 0xFFFF || totalLen > buf.Length) return 0;

            if (!v6)
            {
                if (srcIp == null || dstIp == null || srcIp.Length != 4 || dstIp.Length != 4) return 0;
                ushort id = (ushort)Interlocked.Increment(ref _ipIdCounter);
                buf[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
                buf[1] = 0x00; // DSCP / ECN
                buf[2] = (byte)(totalLen >> 8);
                buf[3] = (byte)totalLen;
                buf[4] = (byte)(id >> 8);
                buf[5] = (byte)id;
                buf[6] = 0x00; // Flags / Fragment offset
                buf[7] = 0x00;
                buf[8] = 64;   // TTL
                buf[9] = 17;   // UDP
                buf[10] = 0;   // Header checksum (calculated by WinDivert)
                buf[11] = 0;
                Buffer.BlockCopy(srcIp, 0, buf, 12, 4);
                Buffer.BlockCopy(dstIp, 0, buf, 16, 4);
            }
            else
            {
                if (srcIp == null || dstIp == null || srcIp.Length != 16 || dstIp.Length != 16) return 0;
                buf[0] = 0x60; // IPv6
                buf[1] = 0x00;
                buf[2] = 0x00;
                buf[3] = 0x00;
                buf[4] = (byte)(udpLen >> 8);
                buf[5] = (byte)udpLen;
                buf[6] = 17;   // Next Header = UDP
                buf[7] = 64;   // Hop Limit
                Buffer.BlockCopy(srcIp, 0, buf, 8, 16);
                Buffer.BlockCopy(dstIp, 0, buf, 24, 16);
            }

            buf[ipHdrLen] = (byte)(srcPort >> 8);
            buf[ipHdrLen + 1] = (byte)srcPort;
            buf[ipHdrLen + 2] = (byte)(dstPort >> 8);
            buf[ipHdrLen + 3] = (byte)dstPort;
            buf[ipHdrLen + 4] = (byte)(udpLen >> 8);
            buf[ipHdrLen + 5] = (byte)udpLen;
            buf[ipHdrLen + 6] = 0; // UDP checksum (calculated by WinDivert)
            buf[ipHdrLen + 7] = 0;

            if (payloadLength > 0)
                Buffer.BlockCopy(payload, payloadOffset, buf, ipHdrLen + 8, payloadLength);

            return totalLen;
        }
    }
}
