
namespace Vector
{
    public static class AppSettings
    {
        // ── Paths ────────────────────────────────────────────────────────────
        public static readonly string DataDir =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                         "Vector");
        public static readonly string WorkspacesDir = Path.Combine(DataDir, "workspaces");
        public static readonly string LogsDir       = Path.Combine(DataDir, "logs");
        public static readonly string DbPath        = Path.Combine(DataDir, "vector.db");
        public static readonly string SettingsPath  = Path.Combine(DataDir, "settings.json");
        public static readonly string EnginePath    =
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "engine", "main.py");

        // ── Defaults ────────────────────────────────────────────────────────
        private static SettingsModel _s = new();

        public static bool  DarkMode          { get => _s.DarkMode;          set { _s.DarkMode = value;          Save(); } }
        public static bool  ShowAds           { get => _s.ShowAds;           set { _s.ShowAds = value;            Save(); } }
        public static bool  AutoSaveWorkspace { get => _s.AutoSaveWorkspace; set { _s.AutoSaveWorkspace = value;  Save(); } }
        public static bool  ReduceMotion      { get => _s.ReduceMotion || !System.Windows.SystemParameters.ClientAreaAnimation; set { _s.ReduceMotion = value; Save(); } }
        public static int   ScanDepth         { get => _s.ScanDepth;         set { _s.ScanDepth = value;          Save(); } }
        public static bool  IsPro             { get => _s.IsPro;             set { _s.IsPro = value;              Save(); } }
        public static string LicenseKey       { get => _s.LicenseKey;        set { _s.LicenseKey = value;         Save(); } }

        public static void Load()
        {
            try
            {
                if (File.Exists(SettingsPath))
                {
                    var json = File.ReadAllText(SettingsPath);
                    _s = JsonSerializer.Deserialize<SettingsModel>(json) ?? new SettingsModel();
                }
            }
            catch { _s = new SettingsModel(); }
        }

        private static void Save()
        {
            try
            {
                var json = JsonSerializer.Serialize(_s, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(SettingsPath, json);
            }
            catch { }
        }

        private class SettingsModel
        {
            public bool   DarkMode          { get; set; } = true;
            public bool   ShowAds           { get; set; } = true;
            public bool   AutoSaveWorkspace { get; set; } = true;
            public bool   ReduceMotion      { get; set; } = false;
            public int    ScanDepth         { get; set; } = 1; // 1=standard, 2=deep (pro)
            public bool   IsPro             { get; set; } = false;
            public string LicenseKey        { get; set; } = string.Empty;
        }
    }
}
