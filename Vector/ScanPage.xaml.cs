using Microsoft.Win32;

namespace Vector
{
    public partial class ScanPage : System.Windows.Controls.Page
    {
        private readonly ScanEngine _engine = new();
        private readonly ObservableCollection<ScanFinding> _allFindings = new();
        private string _severityFilter = "All severities";

        public ScanPage(string? preTarget = null)
        {
            InitializeComponent();
            var target = preTarget ?? ScanState.PendingTarget;
            ScanState.PendingTarget = null;
            if (target is not null) TxtTarget.Text = target;

            _engine.FindingAdded  += OnFindingAdded;
            _engine.RiskUpdated   += OnRiskUpdated;
            _engine.ModuleUpdated += _ => { };  // bindings handle UI
            _engine.Completed     += OnCompleted;
            _engine.Error         += OnError;
            _engine.Started       += OnScanStarted;
            _engine.InitModules();

            ModuleList.ItemsSource   = _engine.Modules;
            FindingsList.ItemsSource = _allFindings;
            EmptyState.Visibility    = Visibility.Visible;
            Unloaded += (_, _) => _engine.Dispose();
        }

        // ── Scan lifecycle ────────────────────────────────────────────────────

        private async void OnStartScan(object sender, RoutedEventArgs e)
        {
            var target = TxtTarget.Text.Trim()
                             .ToLower()
                             .TrimStart('h', 't', 'p', 's', ':', '/');
            if (string.IsNullOrEmpty(target))
            {
                ToastService.Show("Enter a target domain or IP first.", ToastKind.Warn);
                return;
            }

            // Normalize — strip http/https/www if typed
            target = target.TrimStart('/');
            TxtTarget.Text = target;

            var consent = new AuthConsentDialog(target) { Owner = Window.GetWindow(this) };
            if (consent.ShowDialog() != true) return;

            _allFindings.Clear();
            BtnScan.IsEnabled      = false;
            BtnCancel.Visibility   = Visibility.Visible;
            ScanningBadge.Visibility = Visibility.Visible;
            EmptyState.Visibility  = Visibility.Collapsed;
            ResetSeverityCounts();

            var opts = new ScanOptions { Depth = CmbDepth.SelectedIndex + 1 };
            await _engine.StartAsync(target, opts);
        }

        private void OnScanStarted()
        {
            ScanProgressBorder.Visibility = Visibility.Visible;
        }

        private void OnCancel(object sender, RoutedEventArgs e)
        {
            _engine.Cancel();
            FinishScanUI();
            ToastService.Show("Scan cancelled.", ToastKind.Warn);
        }

        // ── Finding handling ──────────────────────────────────────────────────

        private void OnFindingAdded(ScanFinding f)
        {
            // Update all-findings backing store
            if (MatchesFilter(f)) _allFindings.Add(f);
            UpdateSeverityCounts();
            FindingsCount.Text = $"Findings  ({_engine.Findings.Count})";
            EmptyState.Visibility = Visibility.Collapsed;
        }

        private bool MatchesFilter(ScanFinding f)
        {
            if (_severityFilter == "All severities") return true;
            return f.Severity.ToString().Equals(_severityFilter, StringComparison.OrdinalIgnoreCase);
        }

        private void OnFilterChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
        {
            _severityFilter = (SeverityFilter.SelectedItem as ComboBoxItem)?.Content?.ToString()
                              ?? "All severities";
            RefreshFilteredList();
        }

        private void RefreshFilteredList()
        {
            _allFindings.Clear();
            foreach (var f in _engine.Findings)
                if (MatchesFilter(f)) _allFindings.Add(f);
        }

        // ── Risk / completion ─────────────────────────────────────────────────

        private void OnRiskUpdated(int score, string label)
        {
            RiskScore.Text       = score.ToString();
            RiskLabel.Text       = label;
            RiskScore.Foreground = RiskScorer.Color(score);
        }

        private void OnCompleted()
        {
            FinishScanUI();
            ToastService.Show(
                $"Scan complete — {_engine.Findings.Count} findings  |  Risk: {_engine.RiskLabel}",
                ToastKind.Success);

            if (AppSettings.AutoSaveWorkspace) SaveWorkspace();
        }

        private void OnError(string msg)
        {
            FinishScanUI();
            ToastService.Show($"Engine error: {msg}", ToastKind.Error);
            ErrorSystem.Log($"ScanPage engine error: {msg}");
        }

        private void FinishScanUI()
        {
            ScanningBadge.Visibility      = Visibility.Collapsed;
            ScanProgressBorder.Visibility = Visibility.Collapsed;
            BtnCancel.Visibility          = Visibility.Collapsed;
            BtnScan.IsEnabled             = true;
        }

        // ── Severity counts ───────────────────────────────────────────────────

        private void UpdateSeverityCounts()
        {
            var all = _engine.Findings;
            CountCritical.Text = all.Count(f => f.Severity == Severity.Critical).ToString();
            CountHigh.Text     = all.Count(f => f.Severity == Severity.High).ToString();
            CountMedium.Text   = all.Count(f => f.Severity == Severity.Medium).ToString();
            CountLow.Text      = all.Count(f => f.Severity == Severity.Low).ToString();
        }

        private void ResetSeverityCounts()
        {
            CountCritical.Text = "0";
            CountHigh.Text     = "0";
            CountMedium.Text   = "0";
            CountLow.Text      = "0";
            FindingsCount.Text = "Findings";
        }

        // ── Workspace save ────────────────────────────────────────────────────

        private void SaveWorkspace()
        {
            var name = TxtWorkspaceName.Text.Trim();
            if (string.IsNullOrEmpty(name))
                name = $"{_engine.Target}_{DateTime.Now:yyyyMMdd_HHmm}";

            WorkspaceManager.Save(new Workspace
            {
                Name      = name,
                Target    = _engine.Target,
                RiskScore = _engine.RiskScore,
                Findings  = _engine.Findings.ToList(),
            });
        }

        // ── Finding click → detail dialog ────────────────────────────────────

        private void OnFindingClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (sender is Border b && b.DataContext is ScanFinding f)
                new FindingDetailDialog(f) { Owner = Window.GetWindow(this) }.ShowDialog();
        }

        // ── Exports ───────────────────────────────────────────────────────────

        private void OnExportJson(object sender, RoutedEventArgs e)
        {
            if (!_engine.Findings.Any())
            { ToastService.Show("No findings to export.", ToastKind.Warn); return; }

            var dlg = new SaveFileDialog
            {
                Filter   = "JSON Report|*.json",
                FileName = $"vector_{_engine.Target}_{DateTime.Now:yyyyMMdd}",
            };
            if (dlg.ShowDialog() == true)
            {
                try
                {
                    ReportExporter.ExportJson(
                        _engine.Target, _engine.Findings, _engine.RiskScore, dlg.FileName);
                    ToastService.Show("JSON report exported.", ToastKind.Success);
                }
                catch (Exception ex)
                {
                    ToastService.Show($"Export failed: {ex.Message}", ToastKind.Error);
                }
            }
        }

        private void OnExportText(object sender, RoutedEventArgs e)
        {
            if (!_engine.Findings.Any())
            { ToastService.Show("No findings to export.", ToastKind.Warn); return; }

            var dlg = new SaveFileDialog
            {
                Filter   = "Text Report|*.txt",
                FileName = $"vector_{_engine.Target}_{DateTime.Now:yyyyMMdd}",
            };
            if (dlg.ShowDialog() == true)
            {
                try
                {
                    ReportExporter.ExportText(
                        _engine.Target, _engine.Findings, _engine.RiskScore, dlg.FileName);
                    ToastService.Show("Text report exported.", ToastKind.Success);
                }
                catch (Exception ex)
                {
                    ToastService.Show($"Export failed: {ex.Message}", ToastKind.Error);
                }
            }
        }

        private void OnExportCsv(object sender, RoutedEventArgs e)
        {
            if (!_engine.Findings.Any())
            { ToastService.Show("No findings to export.", ToastKind.Warn); return; }

            var dlg = new SaveFileDialog
            {
                Filter   = "CSV IOC Report|*.csv",
                FileName = $"vector_{_engine.Target}_{DateTime.Now:yyyyMMdd}",
            };
            if (dlg.ShowDialog() == true)
            {
                try
                {
                    ReportExporter.ExportCsv(
                        _engine.Target, _engine.Findings, dlg.FileName);
                    ToastService.Show("CSV report exported.", ToastKind.Success);
                }
                catch (Exception ex)
                {
                    ToastService.Show($"Export failed: {ex.Message}", ToastKind.Error);
                }
            }
        }
    }
}
