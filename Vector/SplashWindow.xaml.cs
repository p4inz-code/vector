namespace Vector
{
    public partial class SplashWindow : Window
    {
        public SplashWindow()
        {
            InitializeComponent();
            VersionText.Text = $"v{Brand.Version}  ·  {Brand.BuildId}  ·  {Brand.Studio}";
            Loaded += OnLoaded;
        }

        private async void OnLoaded(object sender, RoutedEventArgs e)
        {
            await Task.Run(() =>
            {
                Step("Loading settings…");
                Thread.Sleep(140);

                Step("Checking engine…");
                ValidateEngine();
                Thread.Sleep(160);

                Step("Verifying license…");
                // LicenseEngine already called in App.OnStartup — just a display step
                Thread.Sleep(180);

                Step("Ready.");
                Thread.Sleep(80);
            });

            var main = new MainWindow();
            Application.Current.MainWindow = main;
            main.Show();
            Close();
        }

        private void Step(string text) => Dispatcher.BeginInvoke(() => StatusText.Text = text);

        private void ValidateEngine()
        {
            if (!File.Exists(AppSettings.EnginePath))
                Dispatcher.Invoke(() => MessageBox.Show(
                    $"Python engine not found.\n\nExpected:\n{AppSettings.EnginePath}\n\n" +
                    "Place the engine\\ folder alongside Vector.exe and run:\n" +
                    "pip install -r engine\\requirements.txt",
                    "Vector — Engine Missing",
                    MessageBoxButton.OK, MessageBoxImage.Warning));
        }
    }
}
