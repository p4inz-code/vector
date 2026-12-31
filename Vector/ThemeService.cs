namespace Vector
{
    /// <summary>
    /// Zinc-Obsidian Dark/Light theme switcher matching P4inz Interactive Labs desktop apps.
    /// </summary>
    public static class ThemeService
    {
        private static readonly (string Key, string DarkHex, string LightHex)[] Tokens =
        {
            ("BgDeep",        "#09090B", "#F1F5F9"),
            ("BgSurface",     "#0C0D12", "#FFFFFF"),
            ("BgCard",        "#111217", "#FFFFFF"),
            ("BgElevated",    "#181920", "#F8FAFC"),
            ("BgHover",       "#23252E", "#E2E8F0"),
            ("Accent",        "#F4F4F5", "#0F172A"),
            ("AccentHover",   "#D4D4D8", "#1E293B"),
            ("AccentFg",      "#09090B", "#FFFFFF"),
            ("Signal",        "#3B82F6", "#2563EB"),
            ("AccentSubtle",  "#181920", "#F1F5F9"),
            ("AccentBorder",  "#3F3F46", "#CBD5E1"),
            ("Teal",          "#10B981", "#059669"),
            ("TealSubtle",    "#0D231C", "#ECFDF5"),
            ("Danger",        "#EF4444", "#DC2626"),
            ("DangerSubtle",  "#2A1215", "#FEF2F2"),
            ("Warn",          "#F59E0B", "#D97706"),
            ("WarnSubtle",    "#291D0B", "#FFFBEB"),
            ("Info",          "#3B82F6", "#2563EB"),
            ("InfoSubtle",    "#101D33", "#EFF6FF"),
            ("TextPrimary",   "#F4F4F5", "#09090B"),
            ("TextSecondary", "#B4B4BE", "#3F3F46"),
            ("TextMuted",     "#8E8E98", "#52525B"),
            ("TextAccent",    "#E4E4E7", "#18181B"),
            ("Border",        "#27272A", "#CBD5E1"),
            ("BorderStrong",  "#3F3F46", "#94A3B8"),
        };

        public static event Action? ThemeChanged;

        public static void Apply(bool dark)
        {
            var res = Application.Current?.Resources;
            if (res is null) return;

            foreach (var (key, darkHex, lightHex) in Tokens)
            {
                var color = (Color)System.Windows.Media.ColorConverter.ConvertFromString(dark ? darkHex : lightHex);
                res[key] = new SolidColorBrush(color);
            }
            ThemeChanged?.Invoke();
        }
    }
}
