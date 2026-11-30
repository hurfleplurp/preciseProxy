using System;
using System.Runtime.Serialization;
using System.Threading;

namespace PreciseProxy.Core
{
    public enum ProxyType
    {
        Socks5 = 0,
        Socks4 = 1,
    }

    public enum RuleMode
    {
        /// <summary>Only the exact process the user picked.</summary>
        ThisProcess = 0,
        /// <summary>The picked process and anything it spawns.</summary>
        ProcessTree = 1,
        /// <summary>Every process running from the same executable path (survives restarts).</summary>
        AllInstances = 2,
    }

    [DataContract]
    public sealed class ProxyProfile
    {
        [DataMember(Order = 0)] public Guid Id { get; set; } = Guid.NewGuid();
        [DataMember(Order = 1)] public string Name { get; set; } = "";
        [DataMember(Order = 2)] public ProxyType Type { get; set; } = ProxyType.Socks5;
        [DataMember(Order = 3)] public string Host { get; set; } = "";
        [DataMember(Order = 4)] public int Port { get; set; } = 1080;
        [DataMember(Order = 5)] public string Username { get; set; } = "";

        /// <summary>DPAPI-protected (current user) password, base64. This is what goes to disk.</summary>
        [DataMember(Order = 6)] public string ProtectedPassword { get; set; } = "";

        [IgnoreDataMember]
        public string Password
        {
            get => Secrets.Unprotect(ProtectedPassword);
            set => ProtectedPassword = Secrets.Protect(value);
        }

        [IgnoreDataMember] public string Endpoint => Host + ":" + Port;
        [IgnoreDataMember] public string TypeLabel => Type == ProxyType.Socks5 ? "SOCKS5" : "SOCKS4";
        [IgnoreDataMember] public bool HasAuth => !string.IsNullOrEmpty(Username);
        [IgnoreDataMember] public string AuthLabel => HasAuth ? " · auth" : "";

        public ProxyProfile Clone() => (ProxyProfile)MemberwiseClone();

        public override string ToString() => Name;
    }

    [DataContract]
    public sealed class TunnelRule
    {
        [DataMember(Order = 0)] public Guid Id { get; set; } = Guid.NewGuid();
        [DataMember(Order = 1)] public RuleMode Mode { get; set; }
        [DataMember(Order = 2)] public string ExePath { get; set; } = "";
        [DataMember(Order = 3)] public string ProcessName { get; set; } = "";
        [DataMember(Order = 4)] public Guid ProxyId { get; set; }
        [DataMember(Order = 5)] public bool BlockUdp { get; set; } = true;

        // PID-bound rules are session-only and never persisted.
        [IgnoreDataMember] public int Pid { get; set; }
        [IgnoreDataMember] public long StartTimeTicks { get; set; }

        [IgnoreDataMember] public bool IsPersistent => Mode == RuleMode.AllInstances;

        // DataContract deserialization skips field initialisers, so create lazily.
        private RuleStats _stats;
        [IgnoreDataMember]
        public RuleStats Stats
        {
            get
            {
                if (_stats == null) Interlocked.CompareExchange(ref _stats, new RuleStats(), null);
                return _stats;
            }
        }

        [IgnoreDataMember]
        public string ModeLabel =>
            Mode == RuleMode.ThisProcess ? "This process" :
            Mode == RuleMode.ProcessTree ? "Process + children" : "All instances";

        [IgnoreDataMember]
        public string TargetLabel => Mode == RuleMode.AllInstances ? ProcessName : ProcessName + " (" + Pid + ")";
    }

    public sealed class RuleStats
    {
        private long _up, _down, _active, _total, _failed, _udpBlocked;
        public long BytesUp => Interlocked.Read(ref _up);
        public long BytesDown => Interlocked.Read(ref _down);
        public long ActiveConnections => Interlocked.Read(ref _active);
        public long TotalConnections => Interlocked.Read(ref _total);
        public long FailedConnections => Interlocked.Read(ref _failed);
        public long UdpBlocked => Interlocked.Read(ref _udpBlocked);

        internal void AddUp(long n) => Interlocked.Add(ref _up, n);
        internal void AddDown(long n) => Interlocked.Add(ref _down, n);
        internal void Opened() { Interlocked.Increment(ref _active); Interlocked.Increment(ref _total); }
        internal void Closed() => Interlocked.Decrement(ref _active);
        internal void Failed() => Interlocked.Increment(ref _failed);
        internal void UdpDropped() => Interlocked.Increment(ref _udpBlocked);
    }

    public sealed class ActivityEntry
    {
        public DateTime Time { get; set; } = DateTime.Now;
        public string Message { get; set; } = "";
        public bool IsError { get; set; }
        public string TimeLabel => Time.ToString("HH:mm:ss");
    }
}
