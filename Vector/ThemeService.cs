namespace Vector
{
    /// <summary>
    /// Graphite &amp; Cobalt Dark/Light theme switcher (P4INZ_RULES #22).
    /// </summary>
    public static class ThemeService
    {
        private static readonly (string Key, string DarkHex, string LightHex)[] Tokens =
        {
            ("BgDeep",        "#0F1115", "#F1F5F9"),
            ("BgSurface",     "#15181F", "#FFFFFF"),
            ("BgCard",        "#1B1F28", "#FFFFFF"),
            ("BgElevated",    "#232834", "#F8FAFC"),
            ("BgHover",       "#2C3240", "#E2E8F0"),
            ("Accent",        "#3B82F6", "#2563EB"),
            ("AccentHover",   "#60A5FA", "#1D4ED8"),
            ("AccentSubtle",  "#172238", "#EFF6FF"),
            ("AccentBorder",  "#2A4470", "#BFDBFE"),
            ("Teal",          "#10B981", "#059669"),
            ("TealSubtle",    "#0E2620", "#ECFDF5"),
            ("Danger",        "#EF4444", "#DC2626"),
            ("DangerSubtle",  "#2D1518", "#FEF2F2"),
            ("Warn",          "#F59E0B", "#D97706"),
            ("WarnSubtle",    "#2C210C", "#FFFBEB"),
            ("Info",          "#38BDF8", "#0284C7"),
            ("InfoSubtle",    "#102436", "#F0F9FF"),
            ("TextPrimary",   "#F1F5F9", "#0F172A"),
            ("TextSecondary", "#A0A8B8", "#475569"),
            ("TextMuted",     "#7E8698", "#64748B"),
            ("TextAccent",    "#60A5FA", "#2563EB"),
            ("Border",        "#262C38", "#CBD5E1"),
            ("BorderStrong",  "#364052", "#94A3B8"),
        };

        public static void Apply(bool dark)
        {
            var res = Application.Current?.Resources;
            if (res is null) return;

            foreach (var (key, darkHex, lightHex) in Tokens)
            {
                var color = (Color)System.Windows.Media.ColorConverter.ConvertFromString(dark ? darkHex : lightHex);
                res[key] = new SolidColorBrush(color);
            }
        }
    }
}
