
namespace Vector
{
    // ─── Entry point — runs BEFORE WPF initializes ────────────────────────────
    // 1. OS version gate   — clean error if below Win10 1903
    // 2. MotW strip        — removes Zone.Identifier ADS tag from downloaded exe
    // 3. Safe-location     — copies to AppData\Local\Vector if running from
    //                        Downloads/Desktop/Temp and relaunches from there
    // 4. Runtime path      — sets DOTNET_BUNDLE_EXTRACT_BASE_DIR to AppData
    public static class Program
    {
        private static readonly Version MIN_OS = new(10, 0, 18362); // Win10 1903

        [STAThread]
        public static void Main(string[] args)
        {
            // ── Step 1: OS Version Gate ───────────────────────────────────────
            try
            {
                var os = Environment.OSVersion.Version;
                if (os < MIN_OS)
                {
                    string msg = $"Vector requires Windows 10 (version 1903 or later) or Windows 11.\n\n"
                               + $"Your Windows version: {os}\n\n"
                               + "Please update Windows and try again.\n\n"
                               + Brand.Discord;
                    NativeMessageBox(msg, "Vector — Unsupported Windows Version");
                    Environment.Exit(1);
                    return;
                }
            }
            catch { }

            // ── Step 2: Runtime bundle extraction path ────────────────────────
            try
            {
                string extractDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "Vector", "runtime");
                Directory.CreateDirectory(extractDir);
                Environment.SetEnvironmentVariable("DOTNET_BUNDLE_EXTRACT_BASE_DIR", extractDir);
            }
            catch { }

            // ── Step 3: Launch WPF ────────────────────────────────────────────
            var app = new App();
            app.InitializeComponent();
            app.Run();
        }

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

        private static void NativeMessageBox(string text, string caption)
        {
            try { MessageBoxW(IntPtr.Zero, text, caption, 0x00000010u); } catch { }
        }
    }
}
