using System.Diagnostics;

namespace Vector
{
    public partial class SettingsPage : System.Windows.Controls.Page
    {
        public SettingsPage()
        {
            InitializeComponent();
            Loaded += OnLoaded;
            Unloaded += (_, _) => DriftSchedulerService.MonitorsUpdated -= RefreshMonitorsThreadSafe;
        }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            ChkAutoSave.IsChecked     = AppSettings.AutoSaveWorkspace;
            ChkDarkMode.IsChecked     = AppSettings.DarkMode;
            ChkReduceMotion.IsChecked = AppSettings.ReduceMotion;
            DataDirText.Text          = AppSettings.DataDir;
            VersionInfo.Text          = $"{Brand.FullName} v{Brand.Version}  ·  {Brand.BuildId}  ·  {Brand.Copyright}";
            DriftSchedulerService.MonitorsUpdated += RefreshMonitorsThreadSafe;
            LoadMonitors();
        }

        private void RefreshMonitorsThreadSafe() => Dispatcher.BeginInvoke(LoadMonitors);

        private void LoadMonitors()
        {
            var items = ScanDatabase.GetMonitors().Select(m => new
            {
                m.Id,
                m.Target,
                Meta = $"{(m.Enabled ? "Active" : "Paused")} · Every {m.IntervalHours}h · Last new: {m.LastNewCount}",
                ToggleText = m.Enabled ? "Pause" : "Resume",
            }).ToList();
            MonitorsList.ItemsSource     = items;
            EmptyMonitorsText.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        private async void OnRunMonitorNow(object sender, RoutedEventArgs e)
        {
            if (sender is FrameworkElement fe && fe.Tag is long id)
            {
                var mon = ScanDatabase.GetMonitors().FirstOrDefault(m => m.Id == id);
                if (mon is null) return;
                ToastService.Show($"Running monitor for {mon.Target}...", ToastKind.Info);
                var note = await DriftSchedulerService.ExecuteMonitorAsync(mon);
                ToastService.Show(
                    note is not null ? $"Drift detected on {mon.Target}: {note.NewCount} new." : $"Monitor complete for {mon.Target} (no new drift).",
                    note is not null ? ToastKind.Warn : ToastKind.Success);
                LoadMonitors();
            }
        }

        private void OnToggleMonitor(object sender, RoutedEventArgs e)
        {
            if (sender is FrameworkElement fe && fe.Tag is long id)
            {
                var mon = ScanDatabase.GetMonitors().FirstOrDefault(m => m.Id == id);
                if (mon is null) return;
                ScanDatabase.SetMonitorEnabled(id, !mon.Enabled);
                LoadMonitors();
            }
        }

        private void OnDeleteMonitor(object sender, RoutedEventArgs e)
        {
            if (sender is FrameworkElement fe && fe.Tag is long id)
            {
                ScanDatabase.DeleteMonitor(id);
                LoadMonitors();
                ToastService.Show("Monitor removed.", ToastKind.Info);
            }
        }

        private void OnAutoSaveChanged(object sender, RoutedEventArgs e)
            => AppSettings.AutoSaveWorkspace = ChkAutoSave.IsChecked == true;

        private void OnDarkModeChanged(object sender, RoutedEventArgs e)
        {
            AppSettings.DarkMode = ChkDarkMode.IsChecked == true;
            ThemeService.Apply(AppSettings.DarkMode);
            if (Window.GetWindow(this) is MainWindow mw) mw.RefreshTierUI();
        }

        private void OnReduceMotionChanged(object sender, RoutedEventArgs e)
            => AppSettings.ReduceMotion = ChkReduceMotion.IsChecked == true;

        private void OnOpenDataDir(object sender, RoutedEventArgs e)
        {
            try { Process.Start("explorer.exe", AppSettings.DataDir); }
            catch { ToastService.Show("Could not open folder.", ToastKind.Error); }
        }

        private void OnClearHistory(object sender, RoutedEventArgs e)
        {
            if (!VectorDialog.ShowConfirm(
                "Clear all scan history?\nThis cannot be undone.",
                "Clear History", "Clear", DialogTone.Danger)) return;
            try
            {
                ScanDatabase.ClearAll();
                ToastService.Show("Scan history cleared.", ToastKind.Success);
            }
            catch (Exception ex) { ToastService.Show($"Failed: {ex.Message}", ToastKind.Error); }
        }

        private void OnDiscord(object sender, RoutedEventArgs e) => Brand.OpenDiscord();
        private void OnGitHub(object sender, RoutedEventArgs e)  => Brand.OpenGitHub();
    }
}
