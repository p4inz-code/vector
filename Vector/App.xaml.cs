namespace Vector
{
    public partial class App : Application
    {
        public static string? PendingCasePath { get; set; }

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);
            if (e.Args.Length > 0 && e.Args[0].EndsWith(".veccase", StringComparison.OrdinalIgnoreCase) && File.Exists(e.Args[0]))
                PendingCasePath = e.Args[0];

            AppDomain.CurrentDomain.UnhandledException += (s, ex) =>
                ErrorSystem.Handle(ex.ExceptionObject as Exception, fatal: true);

            DispatcherUnhandledException += (s, ex) =>
            {
                ErrorSystem.Handle(ex.Exception, fatal: false);
                ex.Handled = true;
            };

            Directory.CreateDirectory(AppSettings.DataDir);
            Directory.CreateDirectory(AppSettings.WorkspacesDir);
            Directory.CreateDirectory(AppSettings.LogsDir);

            ScanDatabase.Init();
            ActivityLog.Init();

            // Integrity check — silent degrade only, never crash
            if (!IntegrityGuard.Check())
                ErrorSystem.Log("IntegrityGuard: mismatch detected on startup");
            else
                IntegrityGuard.RecordHash();

            // License & theme init — always before any UI touches AppSettings
            AppSettings.Load();
            ThemeService.Apply(AppSettings.DarkMode);
            LicenseEngine.Init();

            // Deferred background re-validation (randomized timing)
            _ = Task.Run(LicenseEngine.DeferredValidationAsync);
        }

        protected override void OnExit(System.Windows.ExitEventArgs e)
        {
            TrayService.Dispose();
            base.OnExit(e);
        }
    }
}
