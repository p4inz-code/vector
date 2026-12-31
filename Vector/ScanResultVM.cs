using MediaColor = System.Windows.Media.Color;

namespace Vector
{
    public enum Severity { Info, Low, Medium, High, Critical }

    public class ScanFinding : INotifyPropertyChanged
    {
        private string _status = "pending";

        public string   Module     { get; init; } = string.Empty;
        public Severity Severity   { get; set; }
        public string   Title      { get; set; } = string.Empty;
        public string   Detail     { get; set; } = string.Empty;
        public string   Evidence   { get; set; } = string.Empty;
        public string   Confidence { get; set; } = "Confirmed";
        public string   Fix        { get; set; } = string.Empty;
        public string   Note       { get; set; } = string.Empty;
        public DateTime Time       { get; init; } = DateTime.Now;

        public string Status
        {
            get => _status;
            set { _status = value; OnChanged(); }
        }

        // Short label for badge
        [System.Text.Json.Serialization.JsonIgnore]
        public string SeverityShort => Severity switch
        {
            Severity.Critical => "CRIT",
            Severity.High     => "HIGH",
            Severity.Medium   => "MED",
            Severity.Low      => "LOW",
            _                 => "INFO",
        };

        // Foreground (text) color — theme-aware Graphite & Cobalt
        [System.Text.Json.Serialization.JsonIgnore]
        public SolidColorBrush SeverityColor => Severity switch
        {
            Severity.Critical => Res("Danger",     MediaColor.FromRgb(0xEF, 0x44, 0x44)),
            Severity.High     => Res("Warn",       MediaColor.FromRgb(0xF5, 0x9E, 0x0B)),
            Severity.Medium   => Res("TextAccent", MediaColor.FromRgb(0x60, 0xA5, 0xFA)),
            Severity.Low      => Res("Info",       MediaColor.FromRgb(0x38, 0xBD, 0xF8)),
            _                 => Res("TextMuted",  MediaColor.FromRgb(0x7E, 0x86, 0x98)),
        };

        // Background (badge fill) color
        [System.Text.Json.Serialization.JsonIgnore]
        public SolidColorBrush SeverityBg => Severity switch
        {
            Severity.Critical => Res("DangerSubtle", MediaColor.FromRgb(0x2D, 0x15, 0x18)),
            Severity.High     => Res("WarnSubtle",   MediaColor.FromRgb(0x2C, 0x21, 0x0C)),
            Severity.Medium   => Res("AccentSubtle", MediaColor.FromRgb(0x17, 0x22, 0x38)),
            Severity.Low      => Res("InfoSubtle",   MediaColor.FromRgb(0x10, 0x24, 0x36)),
            _                 => Res("BgElevated",   MediaColor.FromRgb(0x23, 0x28, 0x34)),
        };

        private static SolidColorBrush Res(string key, MediaColor fallback)
            => Application.Current?.TryFindResource(key) as SolidColorBrush ?? new SolidColorBrush(fallback);

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnChanged([CallerMemberName] string? p = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(p));
    }

    public class ScanModule : INotifyPropertyChanged
    {
        private string _status    = "Queued";
        private bool   _running   = false;
        private bool   _isEnabled = true;
        private int    _elapsedMs;
        private int    _count;

        public string Id       { get; init; } = string.Empty;
        public string Name     { get; init; } = string.Empty;
        public string Category { get; init; } = "Passive Recon";
        public string Icon     { get; init; } = string.Empty;
        public bool   IsPro    { get; init; } = false;

        public bool IsEnabled
        {
            get => _isEnabled;
            set
            {
                _isEnabled = value;
                if (!value && Status is "Queued" or "Skipped") Status = "Skipped";
                else if (value && Status == "Skipped") Status = "Queued";
                OnChanged();
            }
        }

        public string Status
        {
            get => _status;
            set { _status = value; OnChanged(); OnChanged(nameof(StatusColor)); OnChanged(nameof(StatusMeta)); }
        }

        public int ElapsedMs
        {
            get => _elapsedMs;
            set { _elapsedMs = value; OnChanged(); OnChanged(nameof(StatusMeta)); }
        }

        public int FindingCount
        {
            get => _count;
            set { _count = value; OnChanged(); OnChanged(nameof(StatusMeta)); }
        }

        public string StatusMeta => Status switch
        {
            "Done" when ElapsedMs > 0 && FindingCount > 0 => $"Done · {ElapsedMs}ms · {FindingCount}",
            "Done" when ElapsedMs > 0                     => $"Done · {ElapsedMs}ms",
            _                                             => Status,
        };

        public bool Running
        {
            get => _running;
            set { _running = value; OnChanged(); }
        }

        public SolidColorBrush StatusColor => Status switch
        {
            "Done"    => Res("Teal",       MediaColor.FromRgb(0x10, 0xB9, 0x81)),
            "Running" => Res("TextAccent", MediaColor.FromRgb(0x60, 0xA5, 0xFA)),
            "Error"   => Res("Danger",     MediaColor.FromRgb(0xEF, 0x44, 0x44)),
            _         => Res("TextMuted",  MediaColor.FromRgb(0x7E, 0x86, 0x98)),
        };

        private static SolidColorBrush Res(string key, MediaColor fallback)
            => Application.Current?.TryFindResource(key) as SolidColorBrush ?? new SolidColorBrush(fallback);

        public Visibility ProBadgeVisibility
            => IsPro ? Visibility.Visible : Visibility.Collapsed;

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnChanged([CallerMemberName] string? p = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(p));
    }

    public class ModuleGroup : INotifyPropertyChanged
    {
        private bool _isExpanded = true;
        private bool _allEnabled = true;

        public string Name { get; init; } = string.Empty;
        public ObservableCollection<ScanModule> Modules { get; } = new();

        public bool IsExpanded
        {
            get => _isExpanded;
            set
            {
                _isExpanded = value;
                OnChanged();
                OnChanged(nameof(ItemsVisibility));
                OnChanged(nameof(ChevronData));
            }
        }

        public bool AllEnabled
        {
            get => _allEnabled;
            set
            {
                _allEnabled = value;
                foreach (var m in Modules) m.IsEnabled = value;
                OnChanged();
                OnChanged(nameof(CountLabel));
            }
        }

        public void SyncHeader()
        {
            _allEnabled = Modules.Count > 0 && Modules.All(m => m.IsEnabled);
            OnChanged(nameof(AllEnabled));
            OnChanged(nameof(CountLabel));
        }

        public string CountLabel => $"{Modules.Count(m => m.IsEnabled)}/{Modules.Count}";

        public Visibility ItemsVisibility => IsExpanded ? Visibility.Visible : Visibility.Collapsed;

        public System.Windows.Media.Geometry? ChevronData
            => Application.Current?.TryFindResource(IsExpanded ? "LucideChevronDown" : "LucideChevronRight")
               as System.Windows.Media.Geometry;

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnChanged([CallerMemberName] string? p = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(p));
    }
}
