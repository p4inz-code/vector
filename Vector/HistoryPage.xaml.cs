namespace Vector
{
    public partial class HistoryPage : System.Windows.Controls.Page
    {
        public HistoryPage() { InitializeComponent(); Loaded += (_, _) => Load(); }

        private void Load()
        {
            var items = ScanDatabase.GetScanHistory().Select(h => new
            {
                h.Target,
                StartedAt    = TryDate(h.StartedAt),
                h.FindingCount,
                RiskLabel    = RiskScorer.Label(h.RiskScore),
                RiskFg       = RiskScorer.ForegroundBrush(h.RiskScore),
                RiskBg       = RiskScorer.BackgroundBrush(h.RiskScore),
            }).ToList();
            HistoryList.ItemsSource = items;
        }

        private static string TryDate(string raw)
            => DateTime.TryParse(raw, out var dt) ? dt.ToString("d MMM yyyy, HH:mm") : raw;
    }
}
