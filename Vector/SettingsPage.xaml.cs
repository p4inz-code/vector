using System.Diagnostics;
using MediaColor = System.Windows.Media.Color;

namespace Vector
{
    public partial class SettingsPage : System.Windows.Controls.Page
    {
        public SettingsPage() { InitializeComponent(); Loaded += OnLoaded; }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            ChkAutoSave.IsChecked     = AppSettings.AutoSaveWorkspace;
            ChkDarkMode.IsChecked     = AppSettings.DarkMode;
            ChkReduceMotion.IsChecked = AppSettings.ReduceMotion;
            DataDirText.Text          = AppSettings.DataDir;
            VersionInfo.Text          = $"{Brand.FullName} v{Brand.Version}  ·  {Brand.BuildId}  ·  {Brand.Copyright}";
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
                File.Delete(AppSettings.DbPath);
                ScanDatabase.Init();
                ToastService.Show("Scan history cleared.", ToastKind.Success);
            }
            catch (Exception ex) { ToastService.Show($"Failed: {ex.Message}", ToastKind.Error); }
        }

        private void OnDiscord(object sender, RoutedEventArgs e) => Brand.OpenDiscord();
        private void OnGitHub(object sender, RoutedEventArgs e)  => Brand.OpenGitHub();
    }
}
