using System.Diagnostics;
using MediaColor = System.Windows.Media.Color;

namespace Vector
{
    public partial class SettingsPage : System.Windows.Controls.Page
    {
        public SettingsPage() { InitializeComponent(); Loaded += OnLoaded; }

        private void OnLoaded(object sender, RoutedEventArgs e)
        {
            ChkAutoSave.IsChecked = AppSettings.AutoSaveWorkspace;
            ChkShowAds.IsChecked  = AppSettings.ShowAds;
            DataDirText.Text      = AppSettings.DataDir;
            VersionInfo.Text      = $"{Brand.FullName} v{Brand.Version}  ·  {Brand.BuildId}  ·  {Brand.Copyright}";

            if (!string.IsNullOrEmpty(AppSettings.LicenseKey))
                TxtKey.Text = AppSettings.LicenseKey;

            BetaNotice.Visibility = LicenseEngine.BetaMode ? Visibility.Visible : Visibility.Collapsed;
            UpdateLicenseBadge();
            UpdateTrialUI();
        }

        private void UpdateTrialUI()
        {
            // Show trial info if on trial
            if (LicenseEngine.IsTrial)
            {
                KeyStatus.Text       = $"Trial active — {LicenseEngine.TrialDaysLeft} day(s) remaining. Activate a Pro key to keep access.";
                KeyStatus.Foreground = new SolidColorBrush(MediaColor.FromRgb(0xF5, 0x9E, 0x0B));
            }
            else if (LicenseEngine.IsTrialExpired)
            {
                KeyStatus.Text       = "Trial expired. Enter a Pro key to continue.";
                KeyStatus.Foreground = new SolidColorBrush(MediaColor.FromRgb(0xEF, 0x44, 0x44));
            }
        }

        private void UpdateLicenseBadge()
        {
            bool isPro = LicenseEngine.HasAccess;
            if (isPro)
            {
                LicenseBadge.Background      = new SolidColorBrush(MediaColor.FromRgb(0x1E, 0x18, 0x30));
                LicenseBadge.BorderBrush     = new SolidColorBrush(MediaColor.FromRgb(0x3D, 0x2E, 0x80));
                LicenseBadge.BorderThickness = new Thickness(1);
                LicenseBadgeText.Text        = LicenseEngine.IsTrial ? "TRIAL" : "PRO";
                LicenseBadgeText.Foreground  = (SolidColorBrush)Application.Current.Resources["TextAccent"];
            }
            else
            {
                LicenseBadge.Background      = (SolidColorBrush)Application.Current.Resources["BgElevated"];
                LicenseBadge.BorderBrush     = (SolidColorBrush)Application.Current.Resources["Border"];
                LicenseBadge.BorderThickness = new Thickness(1);
                LicenseBadgeText.Text        = "FREE";
                LicenseBadgeText.Foreground  = (SolidColorBrush)Application.Current.Resources["TextMuted"];
            }
        }

        private void OnStartTrial(object sender, RoutedEventArgs e)
        {
            var result = LicenseEngine.StartTrial();
            KeyStatus.Text       = result.Message;
            KeyStatus.Foreground = result.Success
                ? (SolidColorBrush)Application.Current.Resources["Teal"]
                : (SolidColorBrush)Application.Current.Resources["Danger"];
            if (result.Success)
            {
                UpdateLicenseBadge();
                if (Window.GetWindow(this) is MainWindow mw) mw.RefreshTierUI();
                ToastService.Show("7-day trial started. Full access unlocked.", ToastKind.Success);
            }
        }

        private async void OnActivate(object sender, RoutedEventArgs e)
        {
            var key = TxtKey.Text.Trim().ToUpper();
            if (string.IsNullOrEmpty(key))
            {
                KeyStatus.Text       = "Enter a license key first.";
                KeyStatus.Foreground = (SolidColorBrush)Application.Current.Resources["Danger"];
                return;
            }
            KeyStatus.Text       = "Validating…";
            KeyStatus.Foreground = (SolidColorBrush)Application.Current.Resources["TextMuted"];

            var result = await LicenseEngine.ActivateKey(key);
            KeyStatus.Text       = result.Message;
            KeyStatus.Foreground = result.Success
                ? (SolidColorBrush)Application.Current.Resources["Teal"]
                : (SolidColorBrush)Application.Current.Resources["Danger"];

            if (result.Success)
            {
                UpdateLicenseBadge();
                ChkShowAds.IsChecked = AppSettings.ShowAds;
                if (Window.GetWindow(this) is MainWindow mw) mw.RefreshTierUI();
                ToastService.Show("Pro license activated.", ToastKind.Success);
            }
        }

        private void OnAutoSaveChanged(object sender, RoutedEventArgs e)
            => AppSettings.AutoSaveWorkspace = ChkAutoSave.IsChecked == true;

        private void OnAdsChanged(object sender, RoutedEventArgs e)
        {
            if (LicenseEngine.HasAccess)
            {
                AppSettings.ShowAds = ChkShowAds.IsChecked == true;
                if (Window.GetWindow(this) is MainWindow mw) mw.RefreshTierUI();
            }
            else
            {
                ChkShowAds.IsChecked = true;
                ToastService.Show("Upgrade to Pro to hide the banner.", ToastKind.Info);
            }
        }

        private void OnOpenDataDir(object sender, RoutedEventArgs e)
        {
            try { Process.Start("explorer.exe", AppSettings.DataDir); }
            catch { ToastService.Show("Could not open folder.", ToastKind.Error); }
        }

        private void OnClearHistory(object sender, RoutedEventArgs e)
        {
            var r = MessageBox.Show("Clear all scan history?\nThis cannot be undone.",
                        "Vector", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (r != MessageBoxResult.Yes) return;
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
