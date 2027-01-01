using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;

namespace PreciseProxy.Core
{
    /// <summary>
    /// Facade the UI talks to: owns proxies, rules, the WinDivert redirector and the local relay.
    /// </summary>
    public sealed class TunnelEngine : IDisposable
    {
        private readonly object _gate = new object();
        private readonly NatTable _nat = new NatTable();
        private readonly ConcurrentQueue<ActivityEntry> _log = new ConcurrentQueue<ActivityEntry>();
        private readonly ConcurrentDictionary<int, CachedMatch> _matchCache = new ConcurrentDictionary<int, CachedMatch>();
        private readonly int _ownPid = Process.GetCurrentProcess().Id;

        private volatile Dictionary<Guid, ProxyProfile> _proxies = new Dictionary<Guid, ProxyProfile>();
        private volatile TunnelRule[] _rules = new TunnelRule[0];
        private int _rulesVersion;

        private Dictionary<int, int> _parents = new Dictionary<int, int>();
        private int _parentsTick = int.MinValue;
        private readonly object _parentsGate = new object();

        private Redirector _redirector;
        private LocalRelay _relay;
        private UdpRelay _udpRelay;
        private Timer _sweeper;

        private sealed class CachedMatch
        {
            public TunnelRule Rule;
            public int Version;
            public int Tick;
        }

        public bool IsRunning { get; private set; }
        public bool BypassLan { get; set; } = true;

        internal bool HasRules => _rules.Length > 0;
        internal bool HasUdpRules { get; private set; }

        public IReadOnlyList<TunnelRule> Rules => _rules;

        // ------------------------------------------------------------ lifecycle

        public void Start()
        {
            lock (_gate)
            {
                if (IsRunning) return;
                FirewallHelper.EnsureInboundRule();
                _relay = new LocalRelay(this, _nat);
                _relay.Start();
                _redirector = new Redirector(this, _nat, _relay.Port, _relay.SupportsIPv6);
                _udpRelay = new UdpRelay(this, _redirector.InjectInbound);
                _redirector.SetUdpRelay(_udpRelay);
                try { _redirector.Start(); }
                catch
                {
                    _udpRelay.Dispose();
                    _relay.Dispose();
                    _udpRelay = null;
                    _relay = null;
                    _redirector = null;
                    throw;
                }
                _sweeper = new Timer(_ => { _nat.Sweep(120000); _udpRelay?.Sweep(120000); }, null, 30000, 30000);
                IsRunning = true;
                Log("Engine started (relay on port " + _relay.Port + ")", false);
            }
        }

        public void Stop()
        {
            lock (_gate)
            {
                if (!IsRunning) return;
                IsRunning = false;
                _sweeper?.Dispose();
                _udpRelay?.Dispose();
                _redirector?.Dispose();
                _relay?.Dispose();
                _nat.Clear();
                _sweeper = null;
                _udpRelay = null;
                _redirector = null;
                _relay = null;
                Log("Engine stopped – all traffic is direct again", false);
            }
        }

        public void Dispose() => Stop();

        // ------------------------------------------------------------ proxies

        public void SetProxies(IEnumerable<ProxyProfile> proxies)
        {
            _proxies = proxies.ToDictionary(p => p.Id, p => p.Clone());
            _udpRelay?.OnProxiesUpdated();
        }

        internal ProxyProfile GetProxy(Guid id) => _proxies.TryGetValue(id, out var p) ? p : null;

        // ------------------------------------------------------------ rules

        public void AddRule(TunnelRule rule)
        {
            lock (_gate)
            {
                _rules = _rules.Where(r => !SameTarget(r, rule)).Concat(new[] { rule }).ToArray();
                RulesChanged();
            }
        }

        public void RemoveRule(Guid id)
        {
            lock (_gate)
            {
                _rules = _rules.Where(r => r.Id != id).ToArray();
                RulesChanged();
            }
            _udpRelay?.CloseSessionsForRule(id);
        }

        public void UpdateRule(TunnelRule rule)
        {
            lock (_gate) RulesChanged();
        }

        private void RulesChanged()
        {
            Interlocked.Increment(ref _rulesVersion);
            HasUdpRules = _rules.Any(r => r.UdpMode != UdpMode.AllowDirect);
        }

        private static bool SameTarget(TunnelRule a, TunnelRule b)
        {
            if (a.Mode != b.Mode) return false;
            if (a.Mode == RuleMode.AllInstances) return string.Equals(a.ExePath, b.ExePath, StringComparison.OrdinalIgnoreCase);
            return a.Pid == b.Pid && a.StartTimeTicks == b.StartTimeTicks;
        }

        /// <summary>Forcibly closes current IPv4 connections of the rule's processes so they reconnect via the proxy.</summary>
        public int ResetExistingConnections(TunnelRule rule)
        {
            return ProcessInfo.ResetTcpConnections(pid => pid != _ownPid && ReferenceEquals(Match(pid), rule));
        }

        /// <summary>Drops rules whose single process (or tree root) has exited. Returns the removed rules.</summary>
        public List<TunnelRule> PruneDeadRules()
        {
            var dead = new List<TunnelRule>();
            lock (_gate)
            {
                foreach (var r in _rules)
                {
                    if (r.Mode == RuleMode.ThisProcess && ProcessInfo.GetStartTime(r.Pid) != r.StartTimeTicks)
                        dead.Add(r);
                }
                if (dead.Count > 0)
                {
                    _rules = _rules.Except(dead).ToArray();
                    RulesChanged();
                }
            }
            foreach (var r in dead) _udpRelay?.CloseSessionsForRule(r.Id);
            return dead;
        }

        // ------------------------------------------------------------ matching (hot path)

        internal TunnelRule Match(int pid)
        {
            var rules = _rules;
            if (rules.Length == 0 || pid <= 4 || pid == _ownPid) return null;

            int version = Volatile.Read(ref _rulesVersion);
            int now = Environment.TickCount;
            if (_matchCache.TryGetValue(pid, out var c) && c.Version == version && unchecked(now - c.Tick) < 5000)
                return c.Rule;

            var rule = ComputeMatch(pid, rules);
            _matchCache[pid] = new CachedMatch { Rule = rule, Version = version, Tick = now };
            if (_matchCache.Count > 4096) _matchCache.Clear();
            return rule;
        }

        private TunnelRule ComputeMatch(int pid, TunnelRule[] rules)
        {
            string path = null;
            long start = -1;

            foreach (var r in rules)
            {
                switch (r.Mode)
                {
                    case RuleMode.ThisProcess:
                        if (pid == r.Pid && StartTime(pid, ref start) == r.StartTimeTicks) return r;
                        break;

                    case RuleMode.AllInstances:
                        if (path == null) path = ProcessInfo.GetImagePath(pid) ?? "";
                        if (path.Length > 0 && string.Equals(path, r.ExePath, StringComparison.OrdinalIgnoreCase)) return r;
                        break;

                    case RuleMode.ProcessTree:
                        if (pid == r.Pid)
                        {
                            if (StartTime(pid, ref start) == r.StartTimeTicks) return r;
                            break;
                        }
                        // Descendants must have started after the root (guards against PID reuse).
                        if (StartTime(pid, ref start) >= r.StartTimeTicks && IsDescendant(pid, r.Pid)) return r;
                        break;
                }
            }
            return null;
        }

        private static long StartTime(int pid, ref long cached)
        {
            if (cached < 0) cached = ProcessInfo.GetStartTime(pid);
            return cached;
        }

        private bool IsDescendant(int pid, int root)
        {
            var parents = Parents(pid);
            int cur = pid;
            for (int depth = 0; depth < 64; depth++)
            {
                if (!parents.TryGetValue(cur, out var parent) || parent == 0 || parent == cur) return false;
                if (parent == root) return true;
                cur = parent;
            }
            return false;
        }

        private Dictionary<int, int> Parents(int mustContain)
        {
            lock (_parentsGate)
            {
                int now = Environment.TickCount;
                int age = unchecked(now - _parentsTick);
                bool stale = age > 3000 || age < 0;
                bool missing = !_parents.ContainsKey(mustContain) && age > 100;
                if (stale || missing)
                {
                    _parents = ProcessInfo.GetParentMap();
                    _parentsTick = now;
                }
                return _parents;
            }
        }

        // ------------------------------------------------------------ activity log

        internal void Log(string message, bool error)
        {
            _log.Enqueue(new ActivityEntry { Message = message, IsError = error });
            while (_log.Count > 1000 && _log.TryDequeue(out _)) { }
        }

        /// <summary>Returns and clears pending activity entries (UI polls this).</summary>
        public List<ActivityEntry> DrainLog()
        {
            var list = new List<ActivityEntry>();
            while (_log.TryDequeue(out var e)) list.Add(e);
            return list;
        }
    }

    internal static class FirewallHelper
    {
        private const string RuleName = "PreciseProxy local relay";

        /// <summary>
        /// Redirected packets reach the relay as inbound traffic, so Windows Firewall must allow inbound
        /// TCP to this exe. The relay itself rejects anything the redirector did not create.
        /// </summary>
        public static void EnsureInboundRule()
        {
            try
            {
                string exe = Process.GetCurrentProcess().MainModule.FileName;
                if (Run("advfirewall firewall show rule name=\"" + RuleName + "\" verbose", out var output) == 0 &&
                    output.IndexOf(exe, StringComparison.OrdinalIgnoreCase) >= 0)
                    return;
                Run("advfirewall firewall delete rule name=\"" + RuleName + "\"", out _);
                Run("advfirewall firewall add rule name=\"" + RuleName + "\" dir=in action=allow protocol=TCP program=\"" + exe + "\" enable=yes profile=any", out _);
            }
            catch
            {
                // Non-fatal: worst case Windows shows its own firewall prompt.
            }
        }

        private static int Run(string args, out string output)
        {
            var psi = new ProcessStartInfo("netsh", args)
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using (var p = Process.Start(psi))
            {
                output = p.StandardOutput.ReadToEnd();
                p.WaitForExit(10000);
                return p.HasExited ? p.ExitCode : -1;
            }
        }
    }
}
