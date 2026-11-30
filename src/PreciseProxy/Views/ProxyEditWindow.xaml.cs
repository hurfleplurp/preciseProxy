using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using PreciseProxy.Core;

namespace PreciseProxy.Views
{
    public partial class ProxyEditWindow : Window
    {
        private readonly ProxyProfile _original;

        /// <summary>The saved profile (a new object; keeps the original Id when editing).</summary>
        public ProxyProfile Result { get; private set; }

        public ProxyEditWindow(ProxyProfile existing)
        {
            InitializeComponent();
            _original = existing;

            if (existing != null)
            {
                Title = "Edit proxy";
                HeaderText.Text = "Edit proxy";
                NameBox.Text = existing.Name;
                TypeCombo.SelectedIndex = existing.Type == ProxyType.Socks5 ? 0 : 1;
                HostBox.Text = existing.Host;
                PortBox.Text = existing.Port.ToString();
                UserBox.Text = existing.Username;
                PassBox.Password = existing.Password;
            }
            else
            {
                Title = "Add proxy";
            }

            UpdateTypeUi();
            Loaded += (s, e) => (existing == null ? HostBox : NameBox).Focus();
        }

        private void TypeCombo_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateTypeUi();

        private void UpdateTypeUi()
        {
            if (PasswordPanel == null) return; // during InitializeComponent
            bool socks5 = TypeCombo.SelectedIndex != 1;
            PasswordPanel.Visibility = socks5 ? Visibility.Visible : Visibility.Collapsed;
            UserLabel.Text = socks5 ? "Username (optional)" : "User ID (optional)";
        }

        private void PortBox_PreviewTextInput(object sender, TextCompositionEventArgs e)
        {
            e.Handled = !e.Text.All(char.IsDigit);
        }

        private void Save_Click(object sender, RoutedEventArgs e)
        {
            string host = HostBox.Text.Trim();
            if (host.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase)) host = host.Substring(9);
            if (host.StartsWith("socks4://", StringComparison.OrdinalIgnoreCase)) host = host.Substring(9);

            // Accept "host:port" pasted into the host box.
            int colon = host.LastIndexOf(':');
            if (colon > 0 && host.IndexOf(':') == colon && int.TryParse(host.Substring(colon + 1), out int pastedPort))
            {
                host = host.Substring(0, colon);
                PortBox.Text = pastedPort.ToString();
            }
            host = host.Trim('[', ']');

            if (host.Length == 0) { ShowError("Enter the proxy's host name or IP address."); return; }
            if (!int.TryParse(PortBox.Text.Trim(), out int port) || port < 1 || port > 65535) { ShowError("Port must be between 1 and 65535."); return; }

            bool socks5 = TypeCombo.SelectedIndex != 1;
            string user = UserBox.Text.Trim();
            string pass = socks5 ? PassBox.Password : "";
            if (socks5 && pass.Length > 0 && user.Length == 0) { ShowError("A password needs a username too."); return; }

            var p = _original?.Clone() ?? new ProxyProfile();
            p.Name = string.IsNullOrWhiteSpace(NameBox.Text) ? host + ":" + port : NameBox.Text.Trim();
            p.Type = socks5 ? ProxyType.Socks5 : ProxyType.Socks4;
            p.Host = host;
            p.Port = port;
            p.Username = user;
            p.Password = pass;

            Result = p;
            DialogResult = true;
        }

        private void ShowError(string message)
        {
            ErrorText.Text = message;
            ErrorText.Visibility = Visibility.Visible;
        }
    }
}
