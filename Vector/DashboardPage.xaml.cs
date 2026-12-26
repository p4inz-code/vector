namespace Vector
{
    public partial class DashboardPage : System.Windows.Controls.Page
    {
        public DashboardPage()
        {
            InitializeComponent();
            Loaded += OnLoaded;
        }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            SubText.Text = $"Welcome back — {DateTime.Now:dddd, d MMMM yyyy}";
            LoadStats();
            LoadRecent();
        }

        private void LoadStats()
        {
            var history = ScanDatabase.GetScanHistory();
            var findings = history.Sum(h => h.FindingCount);
            var critical = ScanDatabase.GetCriticalCount();

            StatScans.Text      = history.Count.ToString();
            StatFindings.Text   = findings.ToString();
            StatCritical.Text   = critical.ToString();
            StatWorkspaces.Text = WorkspaceManager.ListWorkspaces().Count.ToString();
        }

        private void LoadRecent()
        {
            var history = ScanDatabase.GetScanHistory();

            var items = history.Take(8).Select(h => new
            {
                h.Target,
                StartedAt    = TryDate(h.StartedAt),
                h.FindingCount,
                h.RiskScore,
                RiskLabel    = RiskScorer.Label(h.RiskScore),
                RiskFg       = RiskScorer.ForegroundBrush(h.RiskScore),
                RiskBg       = RiskScorer.BackgroundBrush(h.RiskScore),
            }).ToList();

            RecentList.ItemsSource  = items;
            EmptyRecent.Visibility  = items.Any() ? Visibility.Collapsed : Visibility.Visible;
        }

        private static string TryDate(string raw)
            => DateTime.TryParse(raw, out var dt) ? dt.ToString("d MMM yyyy, HH:mm") : raw;

        private void OnQuickScan(object sender, RoutedEventArgs e)
        {
            var t = QuickTarget.Text.Trim();
            if (string.IsNullOrEmpty(t)) return;
            if (Window.GetWindow(this) is MainWindow mw)
            {
                mw.Navigate("scan");
                // Pass target via a simple shared state
                ScanState.PendingTarget = t;
            }
        }

        private void OnQuickTargetKey(object sender, System.Windows.Input.KeyEventArgs e)
        {
            if (e.Key == Key.Enter) OnQuickScan(sender, e);
        }

        private void OnViewAll(object sender, RoutedEventArgs e)
        {
            if (Window.GetWindow(this) is MainWindow mw) mw.Navigate("history");
        }
    }
}
