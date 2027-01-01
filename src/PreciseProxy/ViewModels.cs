using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using PreciseProxy.Core;

namespace PreciseProxy
{
    public sealed class ProcessItem
    {
        public int Pid { get; set; }
        public string Name { get; set; }
        public string Path { get; set; }
        public ImageSource Icon { get; set; }
        public string PathLabel => string.IsNullOrEmpty(Path) ? "(path unavailable – protected/system process)" : Path;

        public bool Matches(string q)
        {
            if (string.IsNullOrEmpty(q)) return true;
            return Name.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0 ||
                   Pid.ToString() == q ||
                   (Path ?? "").IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static readonly Dictionary<string, ImageSource> IconCache = new Dictionary<string, ImageSource>(StringComparer.OrdinalIgnoreCase);

        /// <summary>Snapshot running processes. Call from an STA background thread (icons are frozen).</summary>
        public static List<ProcessItem> Snapshot()
        {
            int own = Process.GetCurrentProcess().Id;
            var list = new List<ProcessItem>();
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.Id <= 4 || p.Id == own) continue;
                    string path = ProcessInfo.GetImagePath(p.Id);
                    string name = string.IsNullOrEmpty(path) ? p.ProcessName + ".exe" : System.IO.Path.GetFileName(path);
                    list.Add(new ProcessItem { Pid = p.Id, Name = name, Path = path, Icon = GetIcon(path) });
                }
                catch { }
                finally { p.Dispose(); }
            }
            return list.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase).ThenBy(i => i.Pid).ToList();
        }

        private static ImageSource GetIcon(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            lock (IconCache)
            {
                if (IconCache.TryGetValue(path, out var cached)) return cached;
            }
            ImageSource src = null;
            try
            {
                using (var icon = System.Drawing.Icon.ExtractAssociatedIcon(path))
                {
                    if (icon != null)
                    {
                        src = Imaging.CreateBitmapSourceFromHIcon(icon.Handle, Int32Rect.Empty, BitmapSizeOptions.FromWidthAndHeight(16, 16));
                        src.Freeze();
                    }
                }
            }
            catch { }
            lock (IconCache) IconCache[path] = src;
            return src;
        }
    }

    public sealed class RuleItem : INotifyPropertyChanged
    {
        private static readonly Brush Idle = Frozen("#9CA3AF");
        private static readonly Brush Busy = Frozen("#16A34A");
        private static readonly Brush Failing = Frozen("#DC2626");

        private readonly Func<Guid, string> _proxyName;
        private long _lastFailed;
        private bool _recentFailure;

        public RuleItem(TunnelRule rule, Func<Guid, string> proxyName)
        {
            Rule = rule;
            _proxyName = proxyName;
        }

        public TunnelRule Rule { get; }

        public string Target => Rule.TargetLabel;
        public string ExePath => string.IsNullOrEmpty(Rule.ExePath) ? Rule.ProcessName : Rule.ExePath;
        public string Scope => Rule.ModeLabel;
        public string ProxyName => _proxyName(Rule.ProxyId) ?? "(missing proxy)";

        public string Connections
        {
            get
            {
                var s = Rule.Stats;
                var text = s.ActiveConnections + " / " + s.TotalConnections;
                return s.FailedConnections > 0 ? text + " (" + s.FailedConnections + ")" : text;
            }
        }

        public string Sent => FormatBytes(Rule.Stats.BytesUp);
        public string Received => FormatBytes(Rule.Stats.BytesDown);

        public string Udp
        {
            get
            {
                var s = Rule.Stats;
                switch (Rule.UdpMode)
                {
                    case UdpMode.Tunnel:
                        long totalPkts = s.UdpPacketsUp + s.UdpPacketsDown;
                        if (totalPkts > 0 || s.UdpActive > 0)
                        {
                            string text = s.UdpActive + " · " + FormatCount(totalPkts) + " pkt";
                            return s.UdpBlocked > 0 ? text + " !" : text;
                        }
                        if (s.UdpBlocked > 0) return "drop (" + s.UdpBlocked + ")";
                        return "tunnel";
                    case UdpMode.Block:
                        return s.UdpBlocked > 0 ? "block (" + s.UdpBlocked + ")" : "block";
                    default:
                        return "direct";
                }
            }
        }

        public string UdpToolTip
        {
            get
            {
                var s = Rule.Stats;
                return "Mode: " + Rule.UdpModeLabel +
                       "\nSessions: " + s.UdpActive + " active / " + s.UdpTotal + " total" +
                       "\nPackets: " + s.UdpPacketsUp + " up / " + s.UdpPacketsDown + " down" +
                       "\nDropped: " + s.UdpBlocked;
            }
        }

        public Brush DotBrush => _recentFailure ? Failing : ((Rule.Stats.ActiveConnections > 0 || Rule.Stats.UdpActive > 0) ? Busy : Idle);

        public void Refresh()
        {
            long failed = Rule.Stats.FailedConnections;
            _recentFailure = failed > _lastFailed;
            _lastFailed = failed;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public static string FormatBytes(long b)
        {
            if (b < 1024) return b + " B";
            if (b < 1024 * 1024) return (b / 1024.0).ToString("0.#") + " KB";
            if (b < 1024L * 1024 * 1024) return (b / (1024.0 * 1024)).ToString("0.#") + " MB";
            return (b / (1024.0 * 1024 * 1024)).ToString("0.##") + " GB";
        }

        public static string FormatCount(long n)
        {
            if (n < 1000) return n.ToString();
            if (n < 1000 * 1000) return (n / 1000.0).ToString("0.#") + "K";
            return (n / (1000.0 * 1000)).ToString("0.#") + "M";
        }

        private static Brush Frozen(string hex)
        {
            var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
            b.Freeze();
            return b;
        }
    }
}
