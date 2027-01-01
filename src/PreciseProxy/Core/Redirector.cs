using System;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;

namespace PreciseProxy.Core
{
    /// <summary>
    /// Packet-level NAT using WinDivert (same technique as WinDivert's "streamdump" sample).
    ///
    ///  Client C:cp → Server S:sp   (outbound SYN from a targeted process)
    ///  is rewritten to   S:cp → C:relay   and re-injected as INBOUND, so the local relay accepts it
    ///  and sees the original server IP as the remote address. The client port (cp) keys the NAT
    ///  table that remembers the original server port (sp).
    ///
    ///  Relay replies  C:relay → S:cp  are rewritten back to  S:sp → C:cp  (inbound) for the client.
    /// </summary>
    internal sealed unsafe class Redirector : IDisposable
    {
        private const int ErrorOperationAborted = 995;
        private const int ErrorNoData = 232;
        private const int ErrorInvalidHandle = 6;

        private readonly TunnelEngine _engine;
        private readonly NatTable _nat;
        private readonly ushort _relayPort;
        private readonly bool _relayV6;
        private readonly int _ownPid;
        private readonly ReaderWriterLockSlim _netCloseLock = new ReaderWriterLockSlim();

        private UdpRelay _udpRelay;
        private IntPtr _net = WinDivertNative.InvalidHandle;
        private IntPtr _sock = WinDivertNative.InvalidHandle;
        private Thread[] _netThreads = new Thread[0];
        private Thread _sockThread;
        private volatile bool _running;

        // Port → PID hints from the WinDivert SOCKET layer (arrive just before the SYN).
        private readonly ConcurrentDictionary<int, int> _socketHints = new ConcurrentDictionary<int, int>();
        // NatTable.Key(v6, udpPort) → (pid, tick) cache, so we don't scan the UDP table on every datagram.
        private readonly ConcurrentDictionary<int, long> _udpOwners = new ConcurrentDictionary<int, long>();

        public Redirector(TunnelEngine engine, NatTable nat, ushort relayPort, bool relayV6)
        {
            _relayV6 = relayV6;
            _engine = engine;
            _nat = nat;
            _relayPort = relayPort;
            _ownPid = System.Diagnostics.Process.GetCurrentProcess().Id;
        }

        internal void SetUdpRelay(UdpRelay udpRelay) => _udpRelay = udpRelay;

        public bool SocketHintsAvailable => _sock != WinDivertNative.InvalidHandle;

        public void Start()
        {
            _net = WinDivertNative.WinDivertOpen("outbound and !loopback and (tcp or udp)", WinDivertLayer.Network, 0, WinDivertFlags.None);
            if (_net == WinDivertNative.InvalidHandle)
            {
                int err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException(WinDivertNative.DescribeOpenError(err), new Win32Exception(err));
            }

            _sock = WinDivertNative.WinDivertOpen("(event == CONNECT or event == BIND or event == CLOSE) and (tcp or udp)",
                WinDivertLayer.Socket, 1, WinDivertFlags.Sniff | WinDivertFlags.RecvOnly);
            if (_sock == WinDivertNative.InvalidHandle)
                _engine.Log("Socket-layer hints unavailable (error " + Marshal.GetLastWin32Error() + "); using port table lookups only.", true);

            _running = true;
            int n = Math.Max(2, Math.Min(4, Environment.ProcessorCount));
            _netThreads = new Thread[n];
            for (int i = 0; i < n; i++)
            {
                _netThreads[i] = new Thread(NetLoop) { IsBackground = true, Name = "PreciseProxy-net-" + i, Priority = ThreadPriority.AboveNormal };
                _netThreads[i].Start();
            }
            if (_sock != WinDivertNative.InvalidHandle)
            {
                _sockThread = new Thread(SocketLoop) { IsBackground = true, Name = "PreciseProxy-sock" };
                _sockThread.Start();
            }
        }

        public bool InjectInbound(byte[] packet, int length, bool v6, uint ifIdx, uint subIfIdx)
        {
            if (!_running || packet == null || length < 20 || length > packet.Length) return false;
            _netCloseLock.EnterReadLock();
            try
            {
                if (!_running || _net == WinDivertNative.InvalidHandle) return false;
                WinDivertAddress addr = default;
                addr.IfIdx = ifIdx;
                addr.SubIfIdx = subIfIdx;
                addr.Outbound = false;
                addr.IPv6 = v6;
                fixed (byte* p = packet)
                {
                    WinDivertNative.WinDivertHelperCalcChecksums(p, (uint)length, &addr, 0);
                    return WinDivertNative.WinDivertSend(_net, p, (uint)length, out _, &addr);
                }
            }
            finally
            {
                _netCloseLock.ExitReadLock();
            }
        }

        public void Dispose()
        {
            _running = false;
            if (_sock != WinDivertNative.InvalidHandle) WinDivertNative.WinDivertShutdown(_sock, WinDivertNative.ShutdownBoth);
            if (_net != WinDivertNative.InvalidHandle) WinDivertNative.WinDivertShutdown(_net, WinDivertNative.ShutdownBoth);
            foreach (var t in _netThreads) t.Join(2000);
            _sockThread?.Join(2000);
            if (_sock != WinDivertNative.InvalidHandle) WinDivertNative.WinDivertClose(_sock);
            _sock = WinDivertNative.InvalidHandle;

            _netCloseLock.EnterWriteLock();
            try
            {
                if (_net != WinDivertNative.InvalidHandle) WinDivertNative.WinDivertClose(_net);
                _net = WinDivertNative.InvalidHandle;
            }
            finally
            {
                _netCloseLock.ExitWriteLock();
            }
        }

        // ---------------------------------------------------------------- socket layer

        private void SocketLoop()
        {
            WinDivertAddress addr;
            while (_running)
            {
                if (!WinDivertNative.WinDivertRecv(_sock, null, 0, out _, &addr))
                {
                    int e = Marshal.GetLastWin32Error();
                    if (!_running || e == ErrorOperationAborted || e == ErrorNoData || e == ErrorInvalidHandle) break;
                    continue;
                }
                if (addr.LocalPort == 0) continue;
                int pid = (int)addr.ProcessId;
                if (addr.Protocol == 17)
                {
                    int uKey = NatTable.Key(addr.IPv6, addr.LocalPort);
                    if (addr.Event == WinDivertEvent.SocketClose)
                        _udpOwners.TryRemove(uKey, out _);
                    else
                        _udpOwners[uKey] = PackOwner(pid); // include _ownPid to overwrite stale entries
                }
                else if (addr.Protocol == 6 && pid != _ownPid && addr.Event != WinDivertEvent.SocketClose)
                {
                    _socketHints[addr.LocalPort] = pid;
                }
            }
        }

        // ---------------------------------------------------------------- network layer

        private enum Verdict { Pass, Drop, Rewritten }

        private void NetLoop()
        {
            var buffer = new byte[0xFFFF + 128];
            fixed (byte* p = buffer)
            {
                WinDivertAddress addr;
                while (_running)
                {
                    if (!WinDivertNative.WinDivertRecv(_net, p, (uint)buffer.Length, out uint len, &addr))
                    {
                        int e = Marshal.GetLastWin32Error();
                        if (!_running || e == ErrorOperationAborted || e == ErrorNoData || e == ErrorInvalidHandle) break;
                        continue;
                    }

                    Verdict v;
                    try { v = Handle(p, (int)len, ref addr); }
                    catch { v = Verdict.Pass; }

                    if (v == Verdict.Drop) continue;
                    if (v == Verdict.Rewritten) WinDivertNative.WinDivertHelperCalcChecksums(p, len, &addr, 0);
                    WinDivertNative.WinDivertSend(_net, p, len, out _, &addr);
                }
            }
        }

        private Verdict Handle(byte* p, int len, ref WinDivertAddress addr)
        {
            if (len < 20) return Verdict.Pass;
            int version = p[0] >> 4;
            int ipLen, proto;
            bool v6;
            if (version == 4)
            {
                ipLen = (p[0] & 0x0F) * 4;
                proto = p[9];
                v6 = false;
                int frag = ((p[6] << 8) | p[7]) & 0x3FFF; // MF flag + fragment offset
                if (frag != 0) return Verdict.Pass;
            }
            else if (version == 6)
            {
                if (len < 40) return Verdict.Pass;
                ipLen = 40;
                proto = p[6]; // extension headers are rare for TCP/UDP; such packets just pass through
                v6 = true;
            }
            else return Verdict.Pass;

            if (proto == 6 && v6 && !_relayV6) return Verdict.Pass;
            if (proto == 6) return len >= ipLen + 20 ? HandleTcp(p, ipLen, v6, ref addr) : Verdict.Pass;
            if (proto == 17) return len >= ipLen + 8 ? HandleUdp(p, len, ipLen, v6, ref addr) : Verdict.Pass;
            return Verdict.Pass;
        }

        private Verdict HandleTcp(byte* p, int t, bool v6, ref WinDivertAddress addr)
        {
            ushort sport = ReadBE(p + t);
            ushort dport = ReadBE(p + t + 2);
            byte flags = p[t + 13];

            // Relay → client direction.
            if (sport == _relayPort)
            {
                if (!_nat.TryGet(NatTable.Key(v6, dport), out var back))
                    return Verdict.Drop; // never let relay packets escape to the network
                back.Touch();
                SwapAddresses(p, v6);
                WriteBE(p + t, back.OrigDstPort);
                addr.Outbound = false;
                return Verdict.Rewritten;
            }

            int key = NatTable.Key(v6, sport);
            bool isSyn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
            if (isSyn)
            {
                var rule = Decide(p, v6, sport, out int pid);
                if (rule != null)
                {
                    var dst = CopyAddress(p, v6, destination: true);
                    _nat.Set(key, new NatEntry(v6, sport, dst, dport, rule, pid));
                }
                else
                {
                    _nat.Remove(key);
                    return Verdict.Pass;
                }
            }

            if (!_nat.TryGet(key, out var e)) return Verdict.Pass;
            if (e.OrigDstPort != dport || !AddressEquals(p, v6, e.OrigDstBytes)) return Verdict.Pass;

            e.Touch();
            SwapAddresses(p, v6);
            WriteBE(p + t + 2, _relayPort);
            addr.Outbound = false;
            return Verdict.Rewritten;
        }

        private TunnelRule Decide(byte* p, bool v6, ushort sport, out int pid)
        {
            pid = 0;
            if (!_engine.HasRules) return null;
            if (_engine.BypassLan && IsLocalOrPrivate(p, v6)) return null;

            if (_socketHints.TryRemove(sport, out var hinted)) pid = hinted;
            if (pid == 0) pid = ProcessInfo.FindTcpOwner(sport, v6);
            if (pid == 0 || pid == _ownPid) return null;
            return _engine.Match(pid);
        }

        private Verdict HandleUdp(byte* p, int len, int u, bool v6, ref WinDivertAddress addr)
        {
            if (!_engine.HasUdpRules) return Verdict.Pass;
            ushort sport = ReadBE(p + u);
            ushort dport = ReadBE(p + u + 2);
            if (_udpRelay != null && _udpRelay.IsOwnPort(v6, sport)) return Verdict.Pass;
            if (IsBroadcastMulticastOrLoopback(p, v6)) return Verdict.Pass;
            if (_engine.BypassLan && IsLocalOrPrivate(p, v6)) return Verdict.Pass;

            int pid = UdpOwner(sport, v6);
            if (pid == 0 || pid == _ownPid) return Verdict.Pass;
            var rule = _engine.Match(pid);
            if (rule == null || rule.UdpMode == UdpMode.AllowDirect) return Verdict.Pass;

            if (rule.UdpMode == UdpMode.Block)
            {
                if (dport == 53) return Verdict.Pass; // plain DNS: blocking it would just break name resolution
                rule.Stats.UdpDropped();
                return Verdict.Drop;
            }

            // UdpMode.Tunnel
            if (_udpRelay == null)
            {
                rule.Stats.UdpDropped();
                return Verdict.Drop;
            }

            int ipEnd = v6 ? Math.Min(len, 40 + ReadBE(p + 4)) : Math.Min(len, ReadBE(p + 2));
            int udpLen = ReadBE(p + u + 4);
            if (udpLen < 8 || u + udpLen > ipEnd)
            {
                rule.Stats.UdpDropped();
                return Verdict.Drop;
            }

            byte[] srcIp = CopyAddress(p, v6, destination: false);
            byte[] dstIp = CopyAddress(p, v6, destination: true);
            int payloadLen = udpLen - 8;
            byte[] payload = new byte[payloadLen];
            if (payloadLen > 0) Marshal.Copy((IntPtr)(p + u + 8), payload, 0, payloadLen);

            _udpRelay.HandleOutbound(v6, srcIp, sport, dstIp, dport, payload, addr.IfIdx, addr.SubIfIdx, rule, pid);
            return Verdict.Drop;
        }

        private int UdpOwner(ushort port, bool v6)
        {
            int now = Environment.TickCount;
            int primary = NatTable.Key(v6, port);
            if (_udpOwners.TryGetValue(primary, out var packed))
            {
                int age = unchecked(now - (int)(packed >> 32));
                if (age >= 0 && age < 10000) return (int)(packed & 0xFFFFFFFF);
            }

            // Dual-stack IPv6 sockets sending IPv4 datagrams report IPv6 in the SOCKET layer.
            int alt = NatTable.Key(!v6, port);
            if (_udpOwners.TryGetValue(alt, out packed))
            {
                int age = unchecked(now - (int)(packed >> 32));
                if (age >= 0 && age < 10000) return (int)(packed & 0xFFFFFFFF);
            }

            int pid = ProcessInfo.FindUdpOwner(port, v6);
            if (pid != 0) _udpOwners[primary] = PackOwner(pid);
            return pid;
        }

        private static bool IsBroadcastMulticastOrLoopback(byte* p, bool v6)
        {
            if (!v6)
            {
                byte a = p[16];
                if (a == 0 && p[17] == 0 && p[18] == 0 && p[19] == 0) return true;
                return a == 127 || a >= 224;
            }
            if (p[24] == 0xFF) return true;
            bool allZero = true;
            for (int i = 0; i < 15; i++) if (p[24 + i] != 0) { allZero = false; break; }
            return allZero && (p[39] == 0 || p[39] == 1);
        }

        private static long PackOwner(int pid) => ((long)Environment.TickCount << 32) | (uint)pid;

        // ---------------------------------------------------------------- packet helpers

        private static ushort ReadBE(byte* b) => (ushort)((b[0] << 8) | b[1]);

        private static void WriteBE(byte* b, ushort v)
        {
            b[0] = (byte)(v >> 8);
            b[1] = (byte)v;
        }

        private static void SwapAddresses(byte* p, bool v6)
        {
            int src = v6 ? 8 : 12, dst = v6 ? 24 : 16, n = v6 ? 16 : 4;
            for (int i = 0; i < n; i++)
            {
                byte tmp = p[src + i];
                p[src + i] = p[dst + i];
                p[dst + i] = tmp;
            }
        }

        private static byte[] CopyAddress(byte* p, bool v6, bool destination)
        {
            int off = v6 ? (destination ? 24 : 8) : (destination ? 16 : 12);
            var a = new byte[v6 ? 16 : 4];
            for (int i = 0; i < a.Length; i++) a[i] = p[off + i];
            return a;
        }

        private static bool AddressEquals(byte* p, bool v6, byte[] dst)
        {
            int off = v6 ? 24 : 16;
            for (int i = 0; i < dst.Length; i++)
                if (p[off + i] != dst[i]) return false;
            return true;
        }

        /// <summary>True for private / link-local / multicast / loopback destinations.</summary>
        private static bool IsLocalOrPrivate(byte* p, bool v6)
        {
            if (!v6)
            {
                byte a = p[16], b = p[17];
                return a == 10 || a == 127 || (a == 172 && (b & 0xF0) == 16) || (a == 192 && b == 168) ||
                       (a == 169 && b == 254) || a >= 224;
            }
            byte f = p[24], s = p[25];
            if (f == 0xFF) return true;                         // multicast
            if (f == 0xFE && (s & 0xC0) == 0x80) return true;   // link-local fe80::/10
            if ((f & 0xFE) == 0xFC) return true;                // unique local fc00::/7
            bool allZero = true;
            for (int i = 0; i < 15; i++) if (p[24 + i] != 0) { allZero = false; break; }
            return allZero && p[39] == 1;                       // ::1
        }

        internal static bool IsLocalOrPrivate(IPAddress ip)
        {
            var b = ip.GetAddressBytes();
            var pkt = new byte[40];
            bool v6 = b.Length == 16;
            Buffer.BlockCopy(b, 0, pkt, v6 ? 24 : 16, b.Length);
            fixed (byte* p = pkt) return IsLocalOrPrivate(p, v6);
        }
    }
}
