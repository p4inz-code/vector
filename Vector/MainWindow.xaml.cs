namespace Vector
{
    public partial class MainWindow : Window
    {
        private Button? _activeNav;

        public MainWindow()
        {
            InitializeComponent();
            Loaded       += OnLoaded;
            StateChanged += OnStateChanged;
        }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            TrayService.Init();
            RefreshTierUI();
            Navigate("dashboard");
        }

        public void RefreshTierUI()
        {
            TierBadge.Background      = new SolidColorBrush(Color.FromRgb(0x1E, 0x18, 0x30));
            TierBadge.BorderBrush     = new SolidColorBrush(Color.FromRgb(0x3D, 0x2E, 0x80));
            TierBadge.BorderThickness = new Thickness(1);
            TierText.Text             = "GPLv3";
            TierText.Foreground       = new SolidColorBrush(Color.FromRgb(0xA7, 0x8B, 0xFA));

            ModuleCountText.Text = "29 modules active";
            ModuleFreeNote.Text  = "Open-source OSINT suite";

            AdBanner.Visibility = Visibility.Collapsed;
        }

        public void Navigate(string page)
        {
            System.Windows.Controls.Page? p = page switch
            {
                "dashboard"  => new DashboardPage(),
                "scan"       => new ScanPage(),
                "workspaces" => new WorkspacesPage(),
                "history"    => new HistoryPage(),
                "settings"   => new SettingsPage(),
                "about"      => new AboutPage(),
                _            => new DashboardPage(),
            };

            PageFrame.Navigate(p);
            SetActiveNav(page);

            PageTitle.Text = page switch
            {
                "dashboard"  => "Dashboard",
                "scan"       => "New Scan",
                "workspaces" => "Workspaces",
                "history"    => "Scan History",
                "settings"   => "Settings",
                "about"      => "About",
                _            => "",
            };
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
                _activeNav.Style = (System.Windows.Style)Resources["NavBtn"];

            if (map.TryGetValue(page, out var btn))
            {
                btn.Style  = (System.Windows.Style)Resources["NavBtnActive"];
                _activeNav = btn;
            }
        }

        private void NavClick(object sender, RoutedEventArgs e)
        {
            if (sender is Button b && b.Tag is string tag)
                Navigate(tag);
        }

        private void OnDiscord(object sender, RoutedEventArgs e)     => Brand.OpenDiscord();
        private void OnUpgradeClick(object sender, RoutedEventArgs e) => Navigate("settings");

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
