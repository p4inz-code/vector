namespace Vector
{
    public partial class AuthConsentDialog : Window
    {
        public bool Confirmed { get; private set; }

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
