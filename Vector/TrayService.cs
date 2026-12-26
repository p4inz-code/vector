namespace Vector
{
    // Uses WinForms NotifyIcon for system tray.
    // All WinForms types are fully qualified to avoid collision with WPF globals.
    public static class TrayService
    {
        private static System.Windows.Forms.NotifyIcon? _icon;

        public static void Init()
        {
            _icon = new System.Windows.Forms.NotifyIcon
            {
                Text    = $"{Brand.Name} v{Brand.Version}",
                Visible = true,
            };

            try
            {
                var icoPath = System.IO.Path.Combine(
                    AppDomain.CurrentDomain.BaseDirectory, "vector.ico");
                if (System.IO.File.Exists(icoPath))
                    _icon.Icon = new System.Drawing.Icon(icoPath);
            }
            catch { }

            var menu = new System.Windows.Forms.ContextMenuStrip();
            menu.Items.Add($"{Brand.Name} v{Brand.Version}").Enabled = false;
            menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            menu.Items.Add("Open",       null, (_, _) => ShowMainWindow());
            menu.Items.Add("New Scan",   null, (_, _) => ShowMainWindow("scan"));
            menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            menu.Items.Add("Discord",    null, (_, _) => Brand.OpenDiscord());
            menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
            menu.Items.Add("Exit",       null, (_, _) => Application.Current.Shutdown());

            _icon.ContextMenuStrip = menu;
            _icon.DoubleClick += (_, _) => ShowMainWindow();
        }

        private static void ShowMainWindow(string? nav = null)
        {
            Application.Current.Dispatcher.Invoke(() =>
            {
                var win = Application.Current.MainWindow;
                if (win is null) return;
                win.Show();
                win.WindowState = WindowState.Normal;
                win.Activate();
                if (nav is not null && win is MainWindow mw)
                    mw.Navigate(nav);
            });
        }

        public static void Dispose()
        {
            _icon?.Dispose();
        }
    }
}
