namespace Vector
{
    public partial class AboutPage : System.Windows.Controls.Page
    {
        public AboutPage()
        {
            InitializeComponent();
            VerText.Text      = $"v{Brand.Version}  ·  {Brand.BuildId}";
            CodenameText.Text = $"CODENAME: {Brand.Codename}  ·  {Brand.Style}";
            CopyText.Text     = Brand.Copyright;
        }

        private void OnDiscord(object sender, RoutedEventArgs e) => Brand.OpenDiscord();
        private void OnGitHub(object sender, RoutedEventArgs e)  => Brand.OpenGitHub();
    }
}
