namespace Vector
{
    public partial class AuthConsentDialog : Window
    {
        private static readonly Dictionary<string, DateTime> _remembered = new(StringComparer.OrdinalIgnoreCase);

        public bool Confirmed { get; private set; }

        public static bool IsRemembered(string target)
            => _remembered.TryGetValue(target, out var exp) && exp > DateTime.UtcNow;

        public AuthConsentDialog(string target)
        {
            InitializeComponent();
            TargetText.Text = target;
        }

        private void OnCheckChanged(object sender, RoutedEventArgs e)
        {
            BtnConfirm.IsEnabled = ChkOwn.IsChecked == true
                                && ChkLegal.IsChecked == true
                                && ChkScope.IsChecked == true;
        }

        private void OnConfirm(object sender, RoutedEventArgs e)
        {
            Confirmed = true;
            if (ChkRemember.IsChecked == true && !string.IsNullOrWhiteSpace(TargetText.Text))
                _remembered[TargetText.Text] = DateTime.UtcNow.AddHours(24);
            ActivityLog.Add("CONSENT", TargetText.Text,
                $"Authorized by user at {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
            DialogResult = true;
            Close();
        }

        private void OnCancel(object sender, RoutedEventArgs e)
        {
            Confirmed    = false;
            DialogResult = false;
            Close();
        }
    }
}
