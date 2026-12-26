namespace Vector
{
    public enum DialogTone { Info, Warn, Danger }

    /// <summary>
    /// Custom Vector-themed modal dialog replacing OS MessageBox calls (P4INZ_RULES #1).
    /// </summary>
    public sealed class VectorDialog : Window
    {
        private VectorDialog(string title, string message, string confirmLabel, string? cancelLabel, DialogTone tone)
        {
            Title                 = title;
            Width                 = 440;
            SizeToContent         = System.Windows.SizeToContent.Height;
            WindowStyle           = WindowStyle.None;
            AllowsTransparency    = true;
            Background            = Brushes.Transparent;
            ResizeMode            = ResizeMode.NoResize;
            ShowInTaskbar         = false;
            WindowStartupLocation = Application.Current?.MainWindow is { IsVisible: true }
                ? WindowStartupLocation.CenterOwner
                : WindowStartupLocation.CenterScreen;

            if (Application.Current?.MainWindow is { IsVisible: true } owner && owner != this)
                Owner = owner;

            var accent = tone switch
            {
                DialogTone.Danger => Color.FromRgb(0xEF, 0x44, 0x44),
                DialogTone.Warn   => Color.FromRgb(0xF5, 0x9E, 0x0B),
                _                 => Color.FromRgb(0x3B, 0x82, 0xF6),
            };

            var root = new Border
            {
                Background      = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("BgSurface")
                                  ?? new SolidColorBrush(Color.FromRgb(0x15, 0x18, 0x1F)),
                BorderBrush     = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("Border")
                                  ?? new SolidColorBrush(Color.FromRgb(0x26, 0x2C, 0x38)),
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(8, 2, 8, 8),
                Padding         = new Thickness(24, 20, 24, 20),
            };

            var stack = new StackPanel();

            // Top accent rule
            stack.Children.Add(new Border
            {
                Height     = 2,
                Background = new SolidColorBrush(accent),
                Margin     = new Thickness(0, 0, 0, 14),
            });

            stack.Children.Add(new TextBlock
            {
                Text       = title,
                FontSize   = 15,
                FontWeight = FontWeights.SemiBold,
                Foreground = new SolidColorBrush(Color.FromRgb(0xF1, 0xF0, 0xF7)),
                Margin     = new Thickness(0, 0, 0, 8),
            });

            stack.Children.Add(new TextBlock
            {
                Text         = message,
                FontSize     = 13,
                Foreground   = new SolidColorBrush(Color.FromRgb(0x9C, 0x9B, 0xAC)),
                TextWrapping = TextWrapping.Wrap,
                LineHeight   = 20,
                Margin       = new Thickness(0, 0, 0, 20),
            });

            var btnRow = new StackPanel
            {
                Orientation         = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
            };

            if (!string.IsNullOrEmpty(cancelLabel))
            {
                var cancelBtn = new Button
                {
                    Content = cancelLabel,
                    Style   = Application.Current?.TryFindResource("BtnGhost") as Style,
                    Padding = new Thickness(16, 8, 16, 8),
                    Margin  = new Thickness(0, 0, 10, 0),
                };
                cancelBtn.Click += (_, _) => { DialogResult = false; Close(); };
                btnRow.Children.Add(cancelBtn);
            }

            var confirmBtn = new Button
            {
                Content         = confirmLabel,
                Padding         = new Thickness(18, 8, 18, 8),
                Foreground      = Brushes.White,
                Background      = new SolidColorBrush(accent),
                BorderThickness = new Thickness(0),
                Cursor          = System.Windows.Input.Cursors.Hand,
                FontWeight      = FontWeights.SemiBold,
            };
            confirmBtn.Click += (_, _) => { DialogResult = true; Close(); };
            btnRow.Children.Add(confirmBtn);

            stack.Children.Add(btnRow);
            root.Child = stack;
            Content    = root;

            KeyDown += (_, e) =>
            {
                if (e.Key == Key.Escape) { DialogResult = false; Close(); }
                else if (e.Key == Key.Enter) { DialogResult = true; Close(); }
            };
        }

        public static void ShowOk(string message, string title = "Vector", DialogTone tone = DialogTone.Info)
        {
            new VectorDialog(title, message, "OK", null, tone).ShowDialog();
        }

        public static bool ShowConfirm(string message, string title = "Vector", string confirmLabel = "Confirm", DialogTone tone = DialogTone.Warn)
        {
            return new VectorDialog(title, message, confirmLabel, "Cancel", tone).ShowDialog() == true;
        }
    }
}
