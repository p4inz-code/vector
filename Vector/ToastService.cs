namespace Vector
{
    public static class ToastService
    {
        private static System.Windows.Controls.Primitives.Popup? _popup;
        private static TextBlock?  _msg;
        private static Border?     _badge;
        private static DispatcherTimer? _timer;

        public static void Init(Panel root)
        {
            _badge = new Border
            {
                CornerRadius    = new CornerRadius(8),
                Padding         = new Thickness(16, 10, 16, 10),
                Background      = (SolidColorBrush)Application.Current.Resources["BgElevated"],
                BorderBrush     = (SolidColorBrush)Application.Current.Resources["Border"],
                BorderThickness = new Thickness(1),
            };

            _msg = new TextBlock
            {
                FontSize   = 13,
                Foreground = (SolidColorBrush)Application.Current.Resources["TextPrimary"],
            };
            _badge.Child = _msg;

            _popup = new System.Windows.Controls.Primitives.Popup
            {
                Child              = _badge,
                Placement          = System.Windows.Controls.Primitives.PlacementMode.Bottom,
                PlacementTarget    = root,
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
            Application.Current.Dispatcher.BeginInvoke(() =>
            {
                _msg.Text = message;
                _badge.BorderBrush = kind switch
                {
                    ToastKind.Success => (SolidColorBrush)Application.Current.Resources["Teal"],
                    ToastKind.Error   => (SolidColorBrush)Application.Current.Resources["Danger"],
                    ToastKind.Warn    => (SolidColorBrush)Application.Current.Resources["Warn"],
                    _                 => (SolidColorBrush)Application.Current.Resources["Border"],
                };
                _popup.IsOpen = true;
                _timer?.Stop();
                _timer?.Start();
            });
        }
    }

    public enum ToastKind { Info, Success, Error, Warn }
}
