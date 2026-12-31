using MediaColor = System.Windows.Media.Color;

namespace Vector
{
    public static class RiskScorer
    {
        private static readonly HashSet<string> HighImpactModules = new(StringComparer.OrdinalIgnoreCase)
            { "breach", "dirbrute", "cors", "redirect", "ports" };

        public static int Calculate(IEnumerable<ScanFinding> findings)
        {
            double score = 0;
            foreach (var f in findings)
            {
                double weight = f.Severity switch
                {
                    Severity.Critical => 25,
                    Severity.High     => 12,
                    Severity.Medium   => 5,
                    Severity.Low      => 2,
                    _                 => 0,
                };
                if (weight > 0 && HighImpactModules.Contains(f.Module))
                    weight *= 1.3;
                score += weight;
            }
            return Math.Min((int)score, 100);
        }

        public static string Label(int score) => score switch
        {
            >= 80 => "Critical",
            >= 60 => "High",
            >= 40 => "Medium",
            >= 20 => "Low",
            _     => "Minimal",
        };

        public static SolidColorBrush Color(int score) => score switch
        {
            >= 80 => Brush(0xEF, 0x44, 0x44),
            >= 60 => Brush(0xF5, 0x9E, 0x0B),
            >= 40 => Brush(0xA7, 0x8B, 0xFA),
            >= 20 => Brush(0x3B, 0x82, 0xF6),
            _     => Brush(0x10, 0xB9, 0x81),
        };

        public static SolidColorBrush ForegroundBrush(int score) => Color(score);

        public static SolidColorBrush BackgroundBrush(int score) => score switch
        {
            >= 80 => Brush(0x2A, 0x10, 0x10),
            >= 60 => Brush(0x2A, 0x1E, 0x06),
            >= 40 => Brush(0x1E, 0x18, 0x30),
            >= 20 => Brush(0x0E, 0x1A, 0x2E),
            _     => Brush(0x0E, 0x24, 0x20),
        };

        private static SolidColorBrush Brush(byte r, byte g, byte b)
            => new SolidColorBrush(MediaColor.FromRgb(r, g, b));
    }
}
