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
            AddItem("Exit",     () => Application.Current?.Shutdown());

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
            try { _driftWin?.Close(); } catch { }
            _menuWin?.Close();
            _icon?.Dispose();
        }

        private static Window? _driftWin;

        /// <summary>
        /// Custom Graphite &amp; Cobalt WPF notification window anchored above tray (replaces OS balloon toast, P4INZ_RULES #1).
        /// </summary>
        public static void ShowDriftAlert(string target, int newCount, int riskDelta)
        {
            try
            {
                _driftWin?.Close();

                var bgSurface = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("BgSurface")
                                ?? new SolidColorBrush(Color.FromRgb(0x0C, 0x0D, 0x12));
                var border    = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("BorderStrong")
                                ?? new SolidColorBrush(Color.FromRgb(0x3F, 0x3F, 0x46));
                var warn      = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("Warn")
                                ?? new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B));
                var textPri   = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("TextPrimary")
                                ?? new SolidColorBrush(Color.FromRgb(0xF4, 0xF4, 0xF5));
                var textSec   = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("TextSecondary")
                                ?? new SolidColorBrush(Color.FromRgb(0xB4, 0xB4, 0xBE));

                var win = new Window
                {
                    Width              = 320,
                    SizeToContent      = System.Windows.SizeToContent.Height,
                    WindowStyle        = WindowStyle.None,
                    AllowsTransparency = true,
                    Background         = Brushes.Transparent,
                    Topmost            = true,
                    ShowInTaskbar      = false,
                    ResizeMode         = ResizeMode.NoResize,
                };

                var stack = new StackPanel();
                stack.Children.Add(new Border { Height = 2, Background = warn, Margin = new Thickness(0, 0, 0, 10) });
                stack.Children.Add(new TextBlock
                {
                    Text       = "Attack-Surface Drift Detected",
                    FontSize   = 12.5,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = textPri,
                    Margin     = new Thickness(0, 0, 0, 4),
                });
                var deltaText = riskDelta > 0 ? $"Risk +{riskDelta}" : "Baseline updated";
                stack.Children.Add(new TextBlock
                {
                    Text         = $"{target}  ·  {newCount} new exposure(s)  ·  {deltaText}",
                    FontSize     = 11.5,
                    Foreground   = textSec,
                    TextWrapping = TextWrapping.Wrap,
                    Margin       = new Thickness(0, 0, 0, 10),
                });

                var openBtn = new Button
                {
                    Content             = "Inspect in History",
                    Style               = Application.Current?.TryFindResource("BtnGhost") as Style,
                    Padding             = new Thickness(10, 4, 10, 4),
                    FontSize            = 11,
                    HorizontalAlignment = HorizontalAlignment.Right,
                };
                openBtn.Click += (_, _) =>
                {
                    win.Close();
                    ShowMainWindow("history");
                };
                stack.Children.Add(openBtn);

                win.Content = new Border
                {
                    Background      = bgSurface,
                    BorderBrush     = border,
                    BorderThickness = new Thickness(1),
                    CornerRadius    = new CornerRadius(8, 2, 8, 8),
                    Padding         = new Thickness(14, 12, 14, 12),
                    Child           = stack,
                };

                var wa = System.Windows.SystemParameters.WorkArea;
                win.Left = wa.Right - win.Width - 14;
                win.Top  = wa.Bottom - 126;

                var autoClose = new DispatcherTimer { Interval = TimeSpan.FromSeconds(8) };
                autoClose.Tick += (_, _) => { autoClose.Stop(); try { win.Close(); } catch { } };
                win.Closed += (_, _) => autoClose.Stop();
                autoClose.Start();

                _driftWin = win;
                win.Show();
            }
            catch { }
        }
    }
}
