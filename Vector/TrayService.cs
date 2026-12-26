namespace Vector
{
    /// <summary>
    /// System tray icon with a custom Graphite &amp; Cobalt WPF popup menu (zero OS ContextMenuStrip).
    /// </summary>
    public static class TrayService
    {
        private static System.Windows.Forms.NotifyIcon? _icon;
        private static Window? _menuWin;

        public static void Init()
        {
            _icon = new System.Windows.Forms.NotifyIcon
            {
                Text    = $"{Brand.Name} v{Brand.Version}",
                Visible = true,
            };

            try
            {
                var icoPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "vector.ico");
                if (File.Exists(icoPath))
                    _icon.Icon = new System.Drawing.Icon(icoPath);
            }
            catch { }

            _icon.DoubleClick += (_, _) => ShowMainWindow();
            _icon.MouseUp += (_, e) =>
            {
                if (e.Button == System.Windows.Forms.MouseButtons.Right)
                    Application.Current?.Dispatcher.BeginInvoke(ShowCustomMenu);
            };
        }

        private static void ShowCustomMenu()
        {
            _menuWin?.Close();

            var bgSurface = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("BgSurface")
                            ?? new SolidColorBrush(Color.FromRgb(0x15, 0x18, 0x1F));
            var border    = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("BorderStrong")
                            ?? new SolidColorBrush(Color.FromRgb(0x36, 0x40, 0x52));
            var textPri   = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("TextPrimary")
                            ?? new SolidColorBrush(Color.FromRgb(0xF1, 0xF5, 0xF9));
            var textMuted = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("TextMuted")
                            ?? new SolidColorBrush(Color.FromRgb(0x7E, 0x86, 0x98));

            var win = new Window
            {
                Width                 = 176,
                SizeToContent         = System.Windows.SizeToContent.Height,
                WindowStyle           = WindowStyle.None,
                AllowsTransparency    = true,
                Background            = Brushes.Transparent,
                Topmost               = true,
                ShowInTaskbar         = false,
                ResizeMode            = ResizeMode.NoResize,
            };

            var stack = new StackPanel();
            stack.Children.Add(new TextBlock
            {
                Text       = $"{Brand.Name} v{Brand.Version}",
                FontSize   = 10.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = textMuted,
                Margin     = new Thickness(10, 6, 10, 6),
            });
            stack.Children.Add(new Separator { Margin = new Thickness(4, 2, 4, 2) });

            void AddItem(string label, Action onClick)
            {
                var b = new Button
                {
                    Content                    = label,
                    Style                      = Application.Current?.TryFindResource("BtnGhost") as Style,
                    BorderThickness            = new Thickness(0),
                    HorizontalContentAlignment = HorizontalAlignment.Left,
                    Padding                    = new Thickness(10, 7, 10, 7),
                    FontSize                   = 12,
                    Foreground                 = textPri,
                };
                b.Click += (_, _) => { win.Close(); onClick(); };
                stack.Children.Add(b);
            }

            AddItem("Open",     () => ShowMainWindow());
            AddItem("New Scan", () => ShowMainWindow("scan"));
            stack.Children.Add(new Separator { Margin = new Thickness(4, 2, 4, 2) });
            AddItem("Website",  () => Brand.OpenDiscord());
            AddItem("Exit",     () => Application.Current.Shutdown());

            win.Content = new Border
            {
                Background      = bgSurface,
                BorderBrush     = border,
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(4, 0, 4, 4),
                Padding         = new Thickness(4),
                Child           = stack,
            };

            var cursor = System.Windows.Forms.Cursor.Position;
            win.Left = Math.Max(8, cursor.X - 176);
            win.Top  = Math.Max(8, cursor.Y - 170);
            win.Deactivated += (_, _) => { try { win.Close(); } catch { } };
            _menuWin = win;
            win.Show();
            win.Activate();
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
            _menuWin?.Close();
            _icon?.Dispose();
        }
    }
}
