using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;

namespace PreciseProxy.Core
{
    /// <summary>One redirected TCP connection, keyed by the client's local port.</summary>
    internal sealed class NatEntry
    {
        public NatEntry(bool v6, ushort clientPort, byte[] origDst, ushort origDstPort, TunnelRule rule, int pid)
        {
            V6 = v6;
            ClientPort = clientPort;
            OrigDstBytes = origDst;
            OrigDstPort = origDstPort;
            Rule = rule;
            Pid = pid;
            Touch();
        }

        public readonly bool V6;
        public readonly ushort ClientPort;
        public readonly byte[] OrigDstBytes;
        public readonly ushort OrigDstPort;
        public readonly TunnelRule Rule;
        public readonly int Pid;

        public volatile bool RelayActive;
        private int _lastSeen;

        public void Touch() => _lastSeen = Environment.TickCount;
        public int IdleMs => unchecked(Environment.TickCount - _lastSeen);
        public IPAddress OrigDst => new IPAddress(OrigDstBytes);
    }

    internal sealed class NatTable
    {
        private readonly ConcurrentDictionary<int, NatEntry> _map = new ConcurrentDictionary<int, NatEntry>();

        public static int Key(bool v6, int port) => (v6 ? 0x10000 : 0) | (port & 0xFFFF);

        public bool TryGet(int key, out NatEntry e) => _map.TryGetValue(key, out e);
        public void Set(int key, NatEntry e) => _map[key] = e;
        public void Remove(int key) => _map.TryRemove(key, out _);
        public void Clear() => _map.Clear();
        public int Count => _map.Count;

        /// <summary>Drop entries that are no longer relayed and have been quiet for a while.</summary>
        public void Sweep(int idleMs)
        {
            var coll = (ICollection<KeyValuePair<int, NatEntry>>)_map;
            foreach (var kv in _map)
            {
                if (!kv.Value.RelayActive && kv.Value.IdleMs > idleMs)
                    coll.Remove(kv); // only removes if the value is still this exact entry
            }
        }
    }
}
