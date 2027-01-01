using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using PreciseProxy.Core;
using PreciseProxy.Views;

namespace PreciseProxy
{
    public partial class MainWindow : Window
    {
        private readonly TunnelEngine _engine = new TunnelEngine();
        private readonly AppConfig _config;
        private readonly ObservableCollection<ProxyProfile> _proxies = new ObservableCollection<ProxyProfile>();
        private readonly ObservableCollection<ProcessItem> _processes = new ObservableCollection<ProcessItem>();
        private readonly ObservableCollection<RuleItem> _rules = new ObservableCollection<RuleItem>();
        private readonly ObservableCollection<ActivityEntry> _activity = new ObservableCollection<ActivityEntry>();
        private readonly DispatcherTimer _tick;
        private ICollectionView _processView;
        private System.Windows.Forms.NotifyIcon _tray;
        private bool _loaded;
        private bool _exiting;
        private bool _trayHintShown;
        private int _tickCount;
        private bool _refreshingProcesses;

        public MainWindow()
        {
            InitializeComponent();
            _config = ConfigStore.Load();

            try { Icon = BitmapFrameFromExe(); } catch { }

            foreach (var p in _config.Proxies) _proxies.Add(p);
            ProxyList.ItemsSource = _proxies;
            RuleProxyCombo.ItemsSource = _proxies;
            RuleList.ItemsSource = _rules;
            ActivityList.ItemsSource = _activity;
            ProcessList.ItemsSource = _processes;
            _processView = CollectionViewSource.GetDefaultView(_processes);
            _processView.Filter = o => ((ProcessItem)o).Matches(SearchBox.Text.Trim());

            BypassLanCheck.IsChecked = _config.BypassLan;
            TrayCheck.IsChecked = _config.MinimizeToTray;
            _engine.BypassLan = _config.BypassLan;
            _engine.SetProxies(_proxies);

            var last = _proxies.FirstOrDefault(p => p.Id == _config.LastProxyId) ?? _proxies.FirstOrDefault();
            RuleProxyCombo.SelectedItem = last;
            ProxyList.SelectedItem = last;

            SetupTray();
            Application.Current.SessionEnding += (s, e) => { _exiting = true; };

            _tick = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromSeconds(1) };
            _tick.Tick += (s, e) => OnTick();
            _tick.Start();

            Loaded += async (s, e) =>
            {
                _loaded = true;
                UpdateHints();
                UpdateEngineUi();
                RestoreSavedRules();
                await RefreshProcessesAsync();
            };
        }

        // ================================================================== engine

        private bool EnsureEngine()
        {
            if (_engine.IsRunning) return true;
            try
            {
                _engine.Start();
                return true;
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "Could not start PreciseProxy", MessageBoxButton.OK, MessageBoxImage.Error);
                return false;
            }
            finally
            {
                UpdateEngineUi();
                DrainLog();
            }
        }

        private void EngineButton_Click(object sender, RoutedEventArgs e)
        {
            if (_engine.IsRunning)
            {
                _engine.Stop();
                UpdateEngineUi();
                DrainLog();
            }
            else
            {
                EnsureEngine();
            }
        }

        private void UpdateEngineUi()
        {
            bool on = _engine.IsRunning;
            StatusText.Text = on ? (_rules.Count > 0 ? "Tunnelling" : "Running") : "Stopped";
            StatusDot.Fill = on ? (Brush)FindResource("SuccessBrush") : new SolidColorBrush(Color.FromRgb(0x9C, 0xA3, 0xAF));
            EngineButton.Content = on ? "Stop" : "Start";
            EngineButton.Style = (Style)FindResource(on ? "DangerButton" : "PrimaryButton");
            if (_tray != null)
            {
                _tray.Text = on ? "PreciseProxy – " + _rules.Count + " tunnel(s) active" : "PreciseProxy – stopped";
                _tray.ContextMenuStrip.Items[1].Text = on ? "Stop all tunnelling" : "Start";
            }
        }

        private void OnTick()
        {
            foreach (var r in _rules) r.Refresh();
            DrainLog();

            if (++_tickCount % 5 == 0)
            {
                // Single-process rules end when their process does.
                foreach (var dead in _engine.PruneDeadRules())
                {
                    var item = _rules.FirstOrDefault(r => r.Rule == dead);
                    if (item != null) _rules.Remove(item);
                    AddActivity(dead.ProcessName + " (" + dead.Pid + ") exited – tunnel removed", false);
                }
                UpdateHints();
                UpdateEngineUi();
            }
        }

        private void DrainLog()
        {
            var entries = _engine.DrainLog();
            if (entries.Count == 0) return;
            foreach (var e in entries) _activity.Add(e);
            while (_activity.Count > 400) _activity.RemoveAt(0);
            ActivityList.ScrollIntoView(_activity[_activity.Count - 1]);
        }

        private void AddActivity(string message, bool error)
        {
            _activity.Add(new ActivityEntry { Message = message, IsError = error });
            while (_activity.Count > 400) _activity.RemoveAt(0);
            ActivityList.ScrollIntoView(_activity[_activity.Count - 1]);
        }

        private void ClearLog_Click(object sender, RoutedEventArgs e) => _activity.Clear();

        // ================================================================== proxies

        private void AddProxy_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new ProxyEditWindow(null) { Owner = this };
            if (dlg.ShowDialog() != true) return;
            _proxies.Add(dlg.Result);
            ProxiesChanged();
            ProxyList.SelectedItem = dlg.Result;
            if (RuleProxyCombo.SelectedItem == null) RuleProxyCombo.SelectedItem = dlg.Result;
        }

        private void EditProxy_Click(object sender, RoutedEventArgs e) => EditSelectedProxy();

        private void ProxyList_MouseDoubleClick(object sender, MouseButtonEventArgs e) => EditSelectedProxy();

        private void EditSelectedProxy()
        {
            if (!(ProxyList.SelectedItem is ProxyProfile current)) return;
            var dlg = new ProxyEditWindow(current) { Owner = this };
            if (dlg.ShowDialog() != true) return;

            bool wasRuleTarget = RuleProxyCombo.SelectedItem == current;
            int idx = _proxies.IndexOf(current);
            _proxies[idx] = dlg.Result; // same Id, so existing tunnels pick up the new settings
            ProxiesChanged();
            ProxyList.SelectedItem = dlg.Result;
            if (wasRuleTarget) RuleProxyCombo.SelectedItem = dlg.Result;
            foreach (var r in _rules) r.Refresh();
        }

        private void DeleteProxy_Click(object sender, RoutedEventArgs e)
        {
            if (!(ProxyList.SelectedItem is ProxyProfile p)) return;
            var users = _rules.Where(r => r.Rule.ProxyId == p.Id).ToList();
            string msg = "Delete proxy \"" + p.Name + "\"?";
            if (users.Count > 0) msg += "\n\n" + users.Count + " active tunnel(s) use it and will be stopped.";
            if (MessageBox.Show(this, msg, "Delete proxy", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;

            foreach (var r in users) RemoveRule(r);
            _proxies.Remove(p);
            ProxiesChanged();
            ProxyList.SelectedItem = _proxies.FirstOrDefault();
            if (RuleProxyCombo.SelectedItem == null) RuleProxyCombo.SelectedItem = _proxies.FirstOrDefault();
        }

        private async void TestProxy_Click(object sender, RoutedEventArgs e)
        {
            if (!(ProxyList.SelectedItem is ProxyProfile p)) return;
            TestProxyButton.IsEnabled = false;
            ShowTestResult("Testing " + p.Name + "…", null);
            try
            {
                var res = await SocksClient.TestFullAsync(p.Clone(), CancellationToken.None);
                ShowTestResult("✓ " + p.Name + " works (" + res.TcpRttMs + " ms · " + res.UdpDetail + ")", true);
            }
            catch (Exception ex)
            {
                ShowTestResult("✗ " + ex.Message, false);
            }
            finally
            {
                TestProxyButton.IsEnabled = true;
            }
        }

        private void ShowTestResult(string text, bool? ok)
        {
            ProxyTestText.Visibility = Visibility.Visible;
            ProxyTestText.Text = text;
            ProxyTestText.Foreground = ok == true ? (Brush)FindResource("SuccessBrush")
                                     : ok == false ? (Brush)FindResource("DangerBrush")
                                     : (Brush)FindResource("SubtleBrush");
        }

        private void ProxyList_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            ProxyTestText.Visibility = Visibility.Collapsed;
            UpdateHints();
        }

        private void ProxiesChanged()
        {
            _engine.SetProxies(_proxies);
            SaveConfig();
            UpdateHints();
        }

        // ================================================================== processes

        private async void RefreshProcesses_Click(object sender, RoutedEventArgs e) => await RefreshProcessesAsync();

        private async Task RefreshProcessesAsync()
        {
            if (_refreshingProcesses) return;
            _refreshingProcesses = true;
            try
            {
                int selectedPid = (ProcessList.SelectedItem as ProcessItem)?.Pid ?? -1;
                var snapshot = await RunSta(ProcessItem.Snapshot);
                _processes.Clear();
                foreach (var p in snapshot) _processes.Add(p);
                var again = _processes.FirstOrDefault(p => p.Pid == selectedPid);
                if (again != null) ProcessList.SelectedItem = again;
                UpdateHints();
            }
            finally
            {
                _refreshingProcesses = false;
            }
        }

        private static Task<T> RunSta<T>(Func<T> work)
        {
            var tcs = new TaskCompletionSource<T>();
            var t = new Thread(() =>
            {
                try { tcs.SetResult(work()); }
                catch (Exception ex) { tcs.SetException(ex); }
            }) { IsBackground = true };
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
            return tcs.Task;
        }

        private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
        {
            SearchPlaceholder.Visibility = string.IsNullOrEmpty(SearchBox.Text) ? Visibility.Visible : Visibility.Collapsed;
            _processView?.Refresh();
            UpdateHints();
        }

        private void ProcessList_MouseDoubleClick(object sender, MouseButtonEventArgs e)
        {
            if (ProcessList.SelectedItem is ProcessItem) Tunnel_Click(sender, e);
        }

        // ================================================================== rules

        private void Tunnel_Click(object sender, RoutedEventArgs e)
        {
            if (!(ProcessList.SelectedItem is ProcessItem proc))
            {
                MessageBox.Show(this, "Select a process from the list first.", "PreciseProxy", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            if (!(RuleProxyCombo.SelectedItem is ProxyProfile proxy))
            {
                MessageBox.Show(this, "Add a proxy first, then pick it in the 'Proxy' box.", "PreciseProxy", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            var mode = (RuleMode)Math.Max(0, ScopeCombo.SelectedIndex);
            if (mode == RuleMode.AllInstances && string.IsNullOrEmpty(proc.Path))
            {
                MessageBox.Show(this, "Windows won't reveal this process's executable path, so 'All instances' can't be used. Choose another scope.",
                    "PreciseProxy", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            long start = ProcessInfo.GetStartTime(proc.Pid);
            if (mode != RuleMode.AllInstances && !IsRunning(proc.Pid))
            {
                MessageBox.Show(this, proc.Name + " (" + proc.Pid + ") is no longer running. Refresh the list.",
                    "PreciseProxy", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var udpMode = UdpModeCombo.SelectedIndex == 0 ? UdpMode.Tunnel
                        : UdpModeCombo.SelectedIndex == 1 ? UdpMode.Block
                        : UdpMode.AllowDirect;

            var rule = new TunnelRule
            {
                Mode = mode,
                Pid = proc.Pid,
                StartTimeTicks = start,
                ExePath = proc.Path ?? "",
                ProcessName = proc.Name,
                ProxyId = proxy.Id,
                UdpMode = udpMode,
            };

            if (!EnsureEngine()) return;
            AddRule(rule);

            _config.LastProxyId = proxy.Id;
            SaveConfig();

            AddActivity("Tunnelling " + rule.TargetLabel + " [" + rule.ModeLabel.ToLowerInvariant() + ", UDP: " + rule.UdpModeLabel.ToLowerInvariant() + "] via " + proxy.Name, false);
            if (udpMode == UdpMode.Tunnel && proxy.Type == ProxyType.Socks4)
                AddActivity("Warning: " + proxy.Name + " is SOCKS4 (no UDP support) – UDP for " + rule.TargetLabel + " will be blocked to prevent leaks.", true);
            if (ResetConnCheck.IsChecked == true)
            {
                int n = _engine.ResetExistingConnections(rule);
                if (n > 0) AddActivity("Reset " + n + " existing connection(s) so they reconnect through the proxy", false);
            }
        }

        private void AddRule(TunnelRule rule)
        {
            _engine.AddRule(rule);
            // Engine replaces rules with the same target; mirror that in the list.
            foreach (var stale in _rules.Where(r => !_engine.Rules.Contains(r.Rule)).ToList()) _rules.Remove(stale);
            _rules.Add(new RuleItem(rule, ProxyName));
            UpdateHints();
            UpdateEngineUi();
        }

        private void RemoveRule_Click(object sender, RoutedEventArgs e)
        {
            if ((sender as FrameworkElement)?.Tag is RuleItem item)
            {
                RemoveRule(item);
                AddActivity("Stopped tunnelling " + item.Target, false);
            }
        }

        private void RemoveRule(RuleItem item)
        {
            _engine.RemoveRule(item.Rule.Id);
            _rules.Remove(item);
            SaveConfig();
            UpdateHints();
            UpdateEngineUi();
        }

        private void RestoreSavedRules()
        {
            var saved = _config.SavedRules.Where(r => _proxies.Any(p => p.Id == r.ProxyId)).ToList();
            if (saved.Count == 0) return;
            if (!EnsureEngine()) return;
            foreach (var r in saved) AddRule(r);
            AddActivity("Restored " + saved.Count + " saved tunnel(s)", false);
        }

        private static bool IsRunning(int pid)
        {
            try
            {
                using (var p = System.Diagnostics.Process.GetProcessById(pid)) return !p.HasExited;
            }
            catch (ArgumentException) { return false; }
            catch { return true; } // access denied etc. – it exists
        }

        private string ProxyName(Guid id) => _proxies.FirstOrDefault(p => p.Id == id)?.Name;

        // ================================================================== settings & persistence

        private void Settings_Changed(object sender, RoutedEventArgs e)
        {
            if (!_loaded) return;
            _config.BypassLan = BypassLanCheck.IsChecked == true;
            _config.MinimizeToTray = TrayCheck.IsChecked == true;
            _engine.BypassLan = _config.BypassLan;
            SaveConfig();
        }

        private void SaveConfig()
        {
            _config.Proxies = _proxies.ToList();
            _config.SavedRules = _rules.Select(r => r.Rule).Where(r => r.IsPersistent).ToList();
            try { ConfigStore.Save(_config); }
            catch (Exception ex) { AddActivity("Could not save settings: " + ex.Message, true); }
        }

        private void UpdateHints()
        {
            NoProxiesHint.Visibility = _proxies.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            NoRulesHint.Visibility = _rules.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            bool anyProcess = _processView != null && !_processView.IsEmpty;
            ProcessHint.Visibility = anyProcess ? Visibility.Collapsed : Visibility.Visible;
            ProcessHint.Text = _processes.Count == 0 ? "Loading processes…" : "No process matches your search.";
            bool hasProxy = ProxyList.SelectedItem != null;
            EditProxyButton.IsEnabled = TestProxyButton.IsEnabled = DeleteProxyButton.IsEnabled = hasProxy;
        }

        // ================================================================== tray & window lifetime

        private void SetupTray()
        {
            var menu = new System.Windows.Forms.ContextMenuStrip();
            menu.Items.Add("Open PreciseProxy", null, (s, e) => ShowFromTray());
            menu.Items.Add("Stop all tunnelling", null, (s, e) => EngineButton_Click(this, new RoutedEventArgs()));
            menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            menu.Items.Add("Exit", null, (s, e) => ExitApp());

            _tray = new System.Windows.Forms.NotifyIcon
            {
                Text = "PreciseProxy",
                ContextMenuStrip = menu,
                Visible = true,
            };
            try { _tray.Icon = System.Drawing.Icon.ExtractAssociatedIcon(System.Reflection.Assembly.GetExecutingAssembly().Location); }
            catch { _tray.Icon = System.Drawing.SystemIcons.Application; }
            _tray.MouseClick += (s, e) =>
            {
                if (e.Button == System.Windows.Forms.MouseButtons.Left) ShowFromTray();
            };
        }

        public void ShowFromTray()
        {
            Show();
            if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
            Activate();
            Topmost = true;  // reliably bring to front
            Topmost = false;
            Focus();
        }

        protected override void OnClosing(CancelEventArgs e)
        {
            if (!_exiting && _config.MinimizeToTray)
            {
                e.Cancel = true;
                Hide();
                if (!_trayHintShown)
                {
                    _trayHintShown = true;
                    _tray.ShowBalloonTip(3000, "PreciseProxy is still running",
                        "Tunnels stay active. Right-click the tray icon to exit.", System.Windows.Forms.ToolTipIcon.Info);
                }
                return;
            }
            base.OnClosing(e);
        }

        protected override void OnClosed(EventArgs e)
        {
            base.OnClosed(e);
            ShutdownApp();
        }

        private void ExitApp()
        {
            _exiting = true;
            Close();
        }

        private void ShutdownApp()
        {
            _tick.Stop();
            SaveConfig();
            _engine.Dispose();
            if (_tray != null)
            {
                _tray.Visible = false;
                _tray.Dispose();
                _tray = null;
            }
            Application.Current.Shutdown();
        }

        private static ImageSource BitmapFrameFromExe()
        {
            var uri = new Uri("pack://application:,,,/app.ico", UriKind.Absolute);
            return System.Windows.Media.Imaging.BitmapFrame.Create(uri);
        }
    }
}
