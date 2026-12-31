namespace Vector
{
    public partial class HistoryPage : System.Windows.Controls.Page
    {
        private List<(string Target, string StartedAt, int RiskScore, int FindingCount)> _all = new();

        public HistoryPage() { InitializeComponent(); Loaded += (_, _) => Load(); }

        private void Load()
        {
            _all = ScanDatabase.GetScanHistory();
            ApplyFilter();
        }

        private void ApplyFilter()
        {
            var q = TxtHistorySearch?.Text?.Trim() ?? string.Empty;
            var filtered = string.IsNullOrEmpty(q)
                ? _all
                : _all.Where(h => h.Target.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();

            HistoryList.ItemsSource = filtered.Select(h => new
            {
                h.Target,
                StartedAt    = TryDate(h.StartedAt),
                h.FindingCount,
                RiskLabel    = RiskScorer.Label(h.RiskScore),
                RiskFg       = RiskScorer.ForegroundBrush(h.RiskScore),
                RiskBg       = RiskScorer.BackgroundBrush(h.RiskScore),
            }).ToList();
        }

        private void OnSearchChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
            => ApplyFilter();

        private void OnHistoryRowActivate(object sender, RoutedEventArgs e)
        {
            if (sender is FrameworkElement fe && fe.Tag is string target &&
                !string.IsNullOrEmpty(target) && Window.GetWindow(this) is MainWindow mw)
            {
                ScanState.PendingTarget = target;
                mw.Navigate("scan");
            }
        }

        private static string TryDate(string raw)
            => DateTime.TryParse(raw, out var dt) ? dt.ToString("d MMM yyyy, HH:mm") : raw;
    }
}
