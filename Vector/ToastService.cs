namespace Vector
{
    public static class ToastService
    {
        private static System.Windows.Controls.Primitives.Popup? _popup;
        private static TextBlock?       _msg;
        private static Border?          _badge;
        private static DispatcherTimer? _timer;

        public static void Init(Panel root)
        {
            _badge = new Border
            {
                CornerRadius    = new CornerRadius(4, 0, 4, 4),
                Padding         = new Thickness(16, 10, 16, 10),
                BorderThickness = new Thickness(1),
                Margin          = new Thickness(0, 0, 0, 14),
            };

            _msg = new TextBlock
            {
                FontSize     = 12.5,
                MaxWidth     = 520,
                TextWrapping = TextWrapping.Wrap,
            };
            _badge.Child = _msg;

            _popup = new System.Windows.Controls.Primitives.Popup
            {
                Child              = _badge,
                Placement          = System.Windows.Controls.Primitives.PlacementMode.Bottom,
                PlacementTarget    = root,
                HorizontalOffset   = 0,
                VerticalOffset     = -56,
                AllowsTransparency = true,
                IsOpen             = false,
            };

            _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
            _timer.Tick += (_, _) =>
            {
                _timer.Stop();
                if (_popup is not null) _popup.IsOpen = false;
            };
        }

        public static void Show(string message, ToastKind kind = ToastKind.Info)
        {
            if (_popup is null || _msg is null || _badge is null) return;
            Application.Current?.Dispatcher.BeginInvoke(() =>
            {
                _badge.Background = Application.Current?.TryFindResource("BgElevated") as System.Windows.Media.Brush
                                    ?? new SolidColorBrush(Color.FromRgb(0x23, 0x28, 0x34));
                _msg.Foreground   = Application.Current?.TryFindResource("TextPrimary") as System.Windows.Media.Brush
                                    ?? new SolidColorBrush(Color.FromRgb(0xF1, 0xF5, 0xF9));
                _msg.Text         = message;
                _badge.BorderBrush = kind switch
                {
                    ToastKind.Success => Application.Current?.TryFindResource("Teal") as System.Windows.Media.Brush
                                         ?? new SolidColorBrush(Color.FromRgb(0x10, 0xB9, 0x81)),
                    ToastKind.Error   => Application.Current?.TryFindResource("Danger") as System.Windows.Media.Brush
                                         ?? new SolidColorBrush(Color.FromRgb(0xEF, 0x44, 0x44)),
                    ToastKind.Warn    => Application.Current?.TryFindResource("Warn") as System.Windows.Media.Brush
                                         ?? new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B)),
                    _                 => Application.Current?.TryFindResource("BorderStrong") as System.Windows.Media.Brush
                                         ?? new SolidColorBrush(Color.FromRgb(0x36, 0x40, 0x52)),
                };
                _popup.IsOpen = true;
                _timer?.Stop();
                _timer?.Start();
            });
        }
    }

    public enum ToastKind { Info, Success, Error, Warn }
}
