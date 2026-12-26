using MediaColor = System.Windows.Media.Color;

namespace Vector
{
    public enum Severity { Info, Low, Medium, High, Critical }

    public class ScanFinding : INotifyPropertyChanged
    {
        private string _status = "pending";

        public string   Module   { get; init; } = string.Empty;
        public Severity Severity { get; set; }
        public string   Title    { get; set; } = string.Empty;
        public string   Detail   { get; set; } = string.Empty;
        public string   Fix      { get; set; } = string.Empty;
        public DateTime Time     { get; init; } = DateTime.Now;

        public string Status
        {
            get => _status;
            set { _status = value; OnChanged(); }
        }

        // Short label for badge
        public string SeverityShort => Severity switch
        {
            Severity.Critical => "CRIT",
            Severity.High     => "HIGH",
            Severity.Medium   => "MED",
            Severity.Low      => "LOW",
            _                 => "INFO",
        };

        // Foreground (text) color
        public SolidColorBrush SeverityColor => Severity switch
        {
            Severity.Critical => B(0xEF, 0x44, 0x44),
            Severity.High     => B(0xF5, 0x9E, 0x0B),
            Severity.Medium   => B(0xA7, 0x8B, 0xFA),
            Severity.Low      => B(0x3B, 0x82, 0xF6),
            _                 => B(0x6B, 0x6A, 0x7E),
        };

        // Background (badge fill) color
        public SolidColorBrush SeverityBg => Severity switch
        {
            Severity.Critical => B(0x2A, 0x10, 0x10),
            Severity.High     => B(0x2A, 0x1E, 0x06),
            Severity.Medium   => B(0x1E, 0x18, 0x30),
            Severity.Low      => B(0x0E, 0x1A, 0x2E),
            _                 => B(0x1A, 0x1A, 0x22),
        };

        private static SolidColorBrush B(byte r, byte g, byte b)
            => new SolidColorBrush(MediaColor.FromRgb(r, g, b));

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnChanged([CallerMemberName] string? p = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(p));
    }

    public class ScanModule : INotifyPropertyChanged
    {
        private string _status  = "Queued";
        private bool   _running = false;

        public string Id     { get; init; } = string.Empty;
        public string Name   { get; init; } = string.Empty;
        public string Icon   { get; init; } = "◈";
        public bool   IsPro  { get; init; } = false;

        public string Status
        {
            get => _status;
            set { _status = value; OnChanged(); OnChanged(nameof(StatusColor)); }
        }

        public bool Running
        {
            get => _running;
            set { _running = value; OnChanged(); }
        }

        public SolidColorBrush StatusColor => Status switch
        {
            "Done"    => new SolidColorBrush(MediaColor.FromRgb(0x10, 0xB9, 0x81)),
            "Running" => new SolidColorBrush(MediaColor.FromRgb(0xA7, 0x8B, 0xFA)),
            "Error"   => new SolidColorBrush(MediaColor.FromRgb(0xEF, 0x44, 0x44)),
            _         => new SolidColorBrush(MediaColor.FromRgb(0x4E, 0x4D, 0x5E)),
        };

        public Visibility ProBadgeVisibility
            => IsPro ? Visibility.Visible : Visibility.Collapsed;

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnChanged([CallerMemberName] string? p = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(p));
    }
}
