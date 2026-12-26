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
                Step("Loading settings…", 25);
                Thread.Sleep(110);

                Step("Checking engine…", 60);
                ValidateEngine();
                Thread.Sleep(120);

                Step("Preparing workspace…", 88);
                Thread.Sleep(110);

                Step("Ready.", 100);
                Thread.Sleep(60);
            });

            var main = new MainWindow();
            Application.Current.MainWindow = main;
            main.Show();
            Close();
        }

        private void Step(string text, double progress)
        {
            Dispatcher.BeginInvoke(() =>
            {
                StatusText.Text = text;
                if (AppSettings.ReduceMotion)
                {
                    ProgressBar.Value = progress;
                    return;
                }
                var anim = new System.Windows.Media.Animation.DoubleAnimation(
                    progress, TimeSpan.FromMilliseconds(160))
                {
                    EasingFunction = new System.Windows.Media.Animation.CubicEase
                    {
                        EasingMode = System.Windows.Media.Animation.EasingMode.EaseOut
                    }
                };
                ProgressBar.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, anim);
            });
        }

        private void ValidateEngine()
        {
            if (!File.Exists(AppSettings.EnginePath))
                Dispatcher.Invoke(() => VectorDialog.ShowOk(
                    $"Python engine not found.\n\nExpected:\n{AppSettings.EnginePath}\n\n" +
                    "Place the engine\\ folder alongside Vector.exe and run:\n" +
                    "pip install -r engine\\requirements.txt",
                    "Vector — Engine Missing",
                    DialogTone.Warn));
        }
    }
}
