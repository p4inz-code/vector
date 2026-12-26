namespace Vector
{
    public static class ErrorSystem
    {
        private static readonly string LogFile =
            Path.Combine(AppSettings.LogsDir, $"error_{DateTime.Now:yyyyMMdd}.log");

        public static void Handle(Exception? ex, bool fatal = false)
        {
            if (ex is null) return;
            try
            {
                var line = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] [{(fatal ? "FATAL" : "ERROR")}] {ex.GetType().Name}: {ex.Message}\n{ex.StackTrace}\n---\n";
                Directory.CreateDirectory(AppSettings.LogsDir);
                File.AppendAllText(LogFile, line);
            }
            catch { }

            if (fatal)
            {
                Application.Current?.Dispatcher.Invoke(() =>
                {
                    MessageBox.Show(
                        $"Vector encountered a critical error and needs to close.\n\n{ex.Message}\n\nCheck logs at:\n{AppSettings.LogsDir}",
                        "Vector — Fatal Error",
                        MessageBoxButton.OK,
                        MessageBoxImage.Error);
                    Application.Current.Shutdown(1);
                });
            }
        }

        public static void Log(string message)
        {
            try
            {
                Directory.CreateDirectory(AppSettings.LogsDir);
                File.AppendAllText(LogFile, $"[{DateTime.Now:HH:mm:ss}] [INFO] {message}\n");
            }
            catch { }
        }
    }
}
