namespace Vector
{
    public static class Brand
    {
        public const string Name       = "Vector";
        public const string FullName   = "Vector OSINT";
        public const string Style      = "VECTOR // OSINT SUITE";
        public const string Codename   = "OBSIDIAN-V";
        public const string Author     = "Atharva Patil (p4inz)";
        public const string Studio     = "P4inz Interactive Labs";
        public const string Discord    = "atharvapatil.tech";
        public const string GitHubRepo = "p4inz-code/vector";
        public const string Copyright  = "© 2026 Atharva Patil (p4inz) — P4inz Interactive Labs. All rights reserved.";
        public const string Tagline    = "Precise. Controlled. Professional.";

        public static readonly string Version    = ResolveVersion();
        public static readonly string VersionTag = $"v{Version}";
        public static readonly string BuildId    = $"VEC-{Version}";

        public static readonly string FullCredit =
            $"{FullName} v{Version} by {Author} — {Studio}\n{Discord}";

        private static string ResolveVersion()
        {
            var v = typeof(Brand).Assembly.GetName().Version;
            if (v is null) return "2.0.0";
            return $"{v.Major}.{v.Minor}.{Math.Max(0, v.Build)}";
        }

        public static void OpenDiscord()
        {
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                { FileName = $"https://{Discord}", UseShellExecute = true });
            }
            catch { }
        }

        public static void OpenGitHub()
        {
            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                { FileName = $"https://github.com/{GitHubRepo}/releases", UseShellExecute = true });
            }
            catch { }
        }
    }
}
