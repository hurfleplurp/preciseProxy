using System;
using System.Threading;
using System.Windows;
using System.Windows.Threading;

namespace PreciseProxy
{
    public partial class App : Application
    {
        private Mutex _singleInstance;
        private EventWaitHandle _showSignal;

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            // Single instance: a second launch just brings the first window forward.
            _singleInstance = new Mutex(true, "PreciseProxy.SingleInstance", out bool first);
            _showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, "PreciseProxy.ShowWindow");
            if (!first)
            {
                _showSignal.Set();
                Shutdown();
                return;
            }

            DispatcherUnhandledException += OnUnhandled;

            var window = new MainWindow();
            MainWindow = window;
            window.Show();

            var listener = new Thread(() =>
            {
                while (_showSignal.WaitOne())
                    Dispatcher.BeginInvoke(new Action(window.ShowFromTray));
            }) { IsBackground = true, Name = "PreciseProxy-show-signal" };
            listener.Start();
        }

        private void OnUnhandled(object sender, DispatcherUnhandledExceptionEventArgs e)
        {
            MessageBox.Show(e.Exception.Message, "PreciseProxy – unexpected error", MessageBoxButton.OK, MessageBoxImage.Error);
            e.Handled = true;
        }

        protected override void OnExit(ExitEventArgs e)
        {
            try { _singleInstance?.ReleaseMutex(); } catch { }
            base.OnExit(e);
        }
    }
}
