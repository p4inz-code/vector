namespace Vector
{
    public static class Brand
    {
        public const string Name        = "Vector";
        public const string FullName    = "Vector OSINT";
        public const string Style       = "VECTOR // OSINT SUITE";
        public const string Codename    = "OBSIDIAN-V";
        public const string Version     = "1.0.0";
        public const string Author      = "Atharva Patil (p4inz)";
        public const string Studio      = "P4inz Interactive Labs";
        public const string Discord     = "atharvapatil.tech";
        public const string GitHubRepo  = "p4inz-code/vector";
        public const string Copyright   = "© 2026 Atharva Patil (p4inz) — P4inz Interactive Labs. All rights reserved.";
        public const string BuildId     = "VEC-" + BuildDate;
        public const string Tagline     = "Precise. Controlled. Professional.";
        private const string BuildDate  = "20260421";

        public static readonly string FullCredit =
            $"{FullName} v{Version} by {Author} — {Studio}\n{Discord}";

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
