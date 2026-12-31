namespace Vector
{
    public partial class MainWindow : Window
    {
        private Button? _activeNav;
        private readonly ScanPage _scanPage = new();

        public MainWindow()
        {
            InitializeComponent();
            Loaded         += OnLoaded;
            StateChanged   += OnStateChanged;
            PreviewKeyDown += OnPreviewKeyDown;
            Closing        += OnClosingGuard;
            Closed         += (_, _) => { DriftSchedulerService.Stop(); _scanPage.DisposeEngine(); };
        }

        private void OnClosingGuard(object? sender, CancelEventArgs e)
        {
            if (!_scanPage.HasUnsavedWork) return;
            var choice = VectorDialog.ShowUnsavedGuard();
            if (choice == "cancel") { e.Cancel = true; return; }
            if (choice == "case" && !_scanPage.SaveEncryptedCase()) { e.Cancel = true; return; }
            if (choice == "txt" && !_scanPage.ExportDefaultText()) { e.Cancel = true; return; }
        }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            ToastService.Init(RootGrid);
            TrayService.Init();
            DriftSchedulerService.Start();
            RefreshTierUI();
            UpdateThemeIcon();
            Navigate("scan");
            if (!string.IsNullOrEmpty(App.PendingCasePath))
            {
                var p = App.PendingCasePath;
                App.PendingCasePath = null;
                Dispatcher.BeginInvoke(() => OpenEncryptedCaseFile(p));
            }
        }

        private void OnPreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
        {
            if (System.Windows.Input.Keyboard.Modifiers != System.Windows.Input.ModifierKeys.Control)
                return;

            switch (e.Key)
            {
                case Key.D1: Navigate("scan");       e.Handled = true; break;
                case Key.D2: Navigate("dashboard");  e.Handled = true; break;
                case Key.D3: Navigate("workspaces"); e.Handled = true; break;
                case Key.D4: Navigate("history");    e.Handled = true; break;
                case Key.D5: Navigate("settings");   e.Handled = true; break;
                case Key.D6: Navigate("about");      e.Handled = true; break;
                case Key.K:  Navigate("scan"); _scanPage.FocusTarget(); e.Handled = true; break;
                case Key.G:  Navigate("scan"); _scanPage.ToggleEntityGraphView(); e.Handled = true; break;
            }
        }

        public void RefreshTierUI()
        {
            VersionBadge.Text    = Brand.VersionTag;
            ModuleCountText.Text = "36 MODULES";
        }

        private void UpdateThemeIcon()
        {
            var key = AppSettings.DarkMode ? "LucideSun" : "LucideMoon";
            if (Application.Current?.TryFindResource(key) is System.Windows.Media.Geometry geo)
                ThemeIcon.Data = geo;
        }

        public void OpenWorkspace(Workspace ws)
        {
            _scanPage.LoadWorkspace(ws);
            Navigate("scan");
        }

        public void OpenEncryptedCaseFile(string? path = null)
        {
            Navigate("scan");
            _scanPage.OpenEncryptedCase(path);
        }

        public void Navigate(string page)
        {
            if (page == "scan" && ScanState.PendingTarget is not null)
            {
                _scanPage.LoadTarget(ScanState.PendingTarget);
                ScanState.PendingTarget = null;
            }

            System.Windows.Controls.Page? p = page switch
            {
                "dashboard"  => new DashboardPage(),
                "scan"       => _scanPage,
                "workspaces" => new WorkspacesPage(),
                "history"    => new HistoryPage(),
                "settings"   => new SettingsPage(),
                "about"      => new AboutPage(),
                _            => _scanPage,
            };

            PageFrame.Navigate(p);
            SetActiveNav(page);

            if (!AppSettings.ReduceMotion)
            {
                var ease = new System.Windows.Media.Animation.CubicEase
                {
                    EasingMode = System.Windows.Media.Animation.EasingMode.EaseOut
                };
                PageFrame.Opacity = 0.0;
                var tt = new System.Windows.Media.TranslateTransform(0, 4);
                PageFrame.RenderTransform = tt;
                PageFrame.BeginAnimation(OpacityProperty,
                    new System.Windows.Media.Animation.DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(160)) { EasingFunction = ease });
                tt.BeginAnimation(System.Windows.Media.TranslateTransform.YProperty,
                    new System.Windows.Media.Animation.DoubleAnimation(4, 0, TimeSpan.FromMilliseconds(160)) { EasingFunction = ease });
            }
            else
            {
                PageFrame.Opacity = 1.0;
                PageFrame.RenderTransform = null;
            }
        }

        private void SetActiveNav(string page)
        {
            var map = new Dictionary<string, Button>
            {
                { "dashboard",  NavDashboard  },
                { "scan",       NavScan       },
                { "workspaces", NavWorkspaces },
                { "history",    NavHistory    },
                { "settings",   NavSettings   },
                { "about",      NavAbout      },
            };

            if (_activeNav is not null)
                _activeNav.Style = (Style)Resources["TopTab"];

            if (map.TryGetValue(page, out var btn))
            {
                btn.Style  = (Style)Resources["TopTabActive"];
                _activeNav = btn;
            }
        }

        private void NavClick(object sender, RoutedEventArgs e)
        {
            if (sender is Button b && b.Tag is string tag)
                Navigate(tag);
        }

        private void OnQuickJump(object sender, RoutedEventArgs e)
        {
            Navigate("scan");
            _scanPage.FocusTarget();
        }

        private void OnToggleTheme(object sender, RoutedEventArgs e)
        {
            AppSettings.DarkMode = !AppSettings.DarkMode;
            ThemeService.Apply(AppSettings.DarkMode);
            UpdateThemeIcon();
            if (PageFrame.Content is SettingsPage)
                Navigate("settings");
        }

        private void OnTitleBarDrag(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (e.ChangedButton == System.Windows.Input.MouseButton.Left)
                DragMove();
        }

        private void OnMinimize(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
        private void OnClose(object sender, RoutedEventArgs e)     => Hide();
        private void OnMaximize(object sender, RoutedEventArgs e)
            => WindowState = WindowState == WindowState.Maximized
                ? WindowState.Normal : WindowState.Maximized;

        private void OnStateChanged(object? sender, EventArgs e)
            => Margin = WindowState == WindowState.Maximized
                ? new Thickness(8) : new Thickness(0);
    }
}
