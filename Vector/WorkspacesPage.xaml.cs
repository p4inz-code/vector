namespace Vector
{
    public partial class WorkspacesPage : System.Windows.Controls.Page
    {
        public WorkspacesPage() { InitializeComponent(); Loaded += (_, _) => Load(); }

        private void Load()
        {
            var names = WorkspaceManager.ListWorkspaces();
            var items = names.Select(n =>
            {
                var ws = WorkspaceManager.Load(n);
                return new
                {
                    Name         = n,
                    Target       = ws?.Target ?? "—",
                    UpdatedAt    = TryDate(ws?.UpdatedAt),
                    FindingCount = ws?.Findings.Count ?? 0,
                    RiskScore    = ws?.RiskScore ?? 0,
                    RiskLabel    = RiskScorer.Label(ws?.RiskScore ?? 0),
                    RiskFg       = RiskScorer.ForegroundBrush(ws?.RiskScore ?? 0),
                    RiskBg       = RiskScorer.BackgroundBrush(ws?.RiskScore ?? 0),
                };
            }).ToList();

            WsList.ItemsSource    = items;
            EmptyState.Visibility = items.Any() ? Visibility.Collapsed : Visibility.Visible;
        }

        private void OnRefresh(object sender, RoutedEventArgs e) => Load();

        private void OnOpenCase(object sender, RoutedEventArgs e)
        {
            if (Window.GetWindow(this) is MainWindow mw)
                mw.OpenEncryptedCaseFile();
        }

        private void OnLoad(object sender, RoutedEventArgs e)
        {
            if (sender is not Button b || b.Tag is not string name) return;
            var ws = WorkspaceManager.Load(name);
            if (ws is null) { ToastService.Show("Workspace not found.", ToastKind.Error); return; }

            if (Window.GetWindow(this) is MainWindow mw)
                mw.OpenWorkspace(ws);
        }

        private void OnDelete(object sender, RoutedEventArgs e)
        {
            if (sender is not Button b || b.Tag is not string name) return;
            if (!VectorDialog.ShowConfirm(
                $"Delete workspace \"{name}\"?\nThis cannot be undone.",
                "Delete Workspace", "Delete", DialogTone.Danger)) return;
            WorkspaceManager.Delete(name);
            Load();
            ToastService.Show("Workspace deleted.", ToastKind.Info);
        }

        private static string TryDate(string? raw)
            => DateTime.TryParse(raw, out var dt) ? dt.ToString("d MMM yyyy, HH:mm") : raw ?? "—";
    }
}
