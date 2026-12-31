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

            var textPri = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("TextPrimary")
                          ?? new SolidColorBrush(Color.FromRgb(0xF1, 0xF5, 0xF9));
            var textSec = (System.Windows.Media.Brush?)Application.Current?.TryFindResource("TextSecondary")
                          ?? new SolidColorBrush(Color.FromRgb(0xA0, 0xA8, 0xB8));

            stack.Children.Add(new TextBlock
            {
                Text       = title,
                FontSize   = 15,
                FontWeight = FontWeights.SemiBold,
                Foreground = textPri,
                Margin     = new Thickness(0, 0, 0, 8),
            });

            stack.Children.Add(new TextBlock
            {
                Text         = message,
                FontSize     = 13,
                Foreground   = textSec,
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

        public static string? ShowPasswordPrompt(string message, string title = "Password Required", string confirmLabel = "Encrypt & Save")
        {
            var bgSurface = Application.Current?.TryFindResource("BgSurface") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0x0C, 0x0D, 0x12));
            var border    = Application.Current?.TryFindResource("Border") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0x27, 0x27, 0x2A));
            var textPri   = Application.Current?.TryFindResource("TextPrimary") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0xF4, 0xF4, 0xF5));
            var textSec   = Application.Current?.TryFindResource("TextSecondary") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0xB4, 0xB4, 0xBE));

            string? result = null;
            var win = new Window
            {
                Title                 = title,
                Width                 = 420,
                SizeToContent         = System.Windows.SizeToContent.Height,
                WindowStyle           = WindowStyle.None,
                AllowsTransparency    = true,
                Background            = Brushes.Transparent,
                ResizeMode            = ResizeMode.NoResize,
                ShowInTaskbar         = false,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Owner                 = Application.Current?.MainWindow,
            };

            var stack = new StackPanel();
            stack.Children.Add(new TextBlock { Text = title, FontSize = 15, FontWeight = FontWeights.SemiBold, Foreground = textPri, Margin = new Thickness(0, 0, 0, 6) });
            stack.Children.Add(new TextBlock { Text = message, FontSize = 12.5, Foreground = textSec, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 12) });

            var pwdBox = new System.Windows.Controls.PasswordBox
            {
                Height     = 36,
                Padding    = new Thickness(10, 6, 10, 6),
                FontSize   = 13,
                Foreground = textPri,
                Background = Application.Current?.TryFindResource("BgElevated") as System.Windows.Media.Brush
                             ?? new SolidColorBrush(Color.FromRgb(0x18, 0x19, 0x20)),
                BorderBrush = border,
                Margin     = new Thickness(0, 0, 0, 16),
            };
            stack.Children.Add(pwdBox);

            var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            var cancel = new Button { Content = "Cancel", Style = Application.Current?.TryFindResource("BtnGhost") as Style, Padding = new Thickness(14, 7, 14, 7), Margin = new Thickness(0, 0, 8, 0) };
            cancel.Click += (_, _) => { win.DialogResult = false; win.Close(); };
            var ok = new Button { Content = confirmLabel, Style = Application.Current?.TryFindResource("BtnPrimary") as Style, Padding = new Thickness(16, 7, 16, 7) };
            ok.Click += (_, _) => { result = pwdBox.Password; win.DialogResult = true; win.Close(); };
            row.Children.Add(cancel);
            row.Children.Add(ok);
            stack.Children.Add(row);

            win.KeyDown += (_, e) =>
            {
                if (e.Key == Key.Escape) { win.DialogResult = false; win.Close(); }
                else if (e.Key == Key.Enter) { result = pwdBox.Password; win.DialogResult = true; win.Close(); }
            };
            win.Content = new Border { Background = bgSurface, BorderBrush = border, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(6, 0, 6, 6), Padding = new Thickness(22, 18, 22, 18), Child = stack };
            win.Loaded += (_, _) => pwdBox.Focus();
            return win.ShowDialog() == true ? result : null;
        }

        public static string? ShowExportPicker()
        {
            var bgSurface = Application.Current?.TryFindResource("BgSurface") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0x0C, 0x0D, 0x12));
            var border    = Application.Current?.TryFindResource("Border") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0x27, 0x27, 0x2A));
            var textPri   = Application.Current?.TryFindResource("TextPrimary") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0xF4, 0xF4, 0xF5));
            var textSec   = Application.Current?.TryFindResource("TextSecondary") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0xB4, 0xB4, 0xBE));

            string? chosen = null;
            var win = new Window
            {
                Title                 = "Export Investigation",
                Width                 = 440,
                SizeToContent         = System.Windows.SizeToContent.Height,
                WindowStyle           = WindowStyle.None,
                AllowsTransparency    = true,
                Background            = Brushes.Transparent,
                ResizeMode            = ResizeMode.NoResize,
                ShowInTaskbar         = false,
                WindowStartupLocation = Application.Current?.MainWindow is { IsVisible: true }
                    ? WindowStartupLocation.CenterOwner
                    : WindowStartupLocation.CenterScreen,
                Owner                 = Application.Current?.MainWindow,
            };

            var stack = new StackPanel();
            stack.Children.Add(new TextBlock { Text = "Export Investigation", FontSize = 15, FontWeight = FontWeights.SemiBold, Foreground = textPri, Margin = new Thickness(0, 0, 0, 6) });
            stack.Children.Add(new TextBlock { Text = "Choose a report or container format for the active workspace findings.", FontSize = 12.5, Foreground = textSec, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 14) });

            var formats = new (string Id, string Label, string Desc)[]
            {
                ("sarif",   "SARIF 2.1.0 (.sarif)",        "GitHub Code Scanning & CI/CD security pipelines"),
                ("xml",     "XML Report (.xml)",           "Structured XML for SIEM & audit ingestion"),
                ("ndjson",  "NDJSON Stream (.ndjson)",     "Newline-delimited JSON for Splunk, Elastic & jq"),
                ("html",    "HTML Executive (.html)",      "Standalone printable report"),
                ("json",    "JSON (.json)",                "Full structured findings & metadata"),
                ("csv",     "CSV IOC Table (.csv)",        "Spreadsheet-safe tabular export"),
                ("md",      "Markdown (.md)",              "Documentation & ticket-ready report"),
                ("txt",     "Plain Text (.txt)",           "Clean terminal & email summary"),
                ("veccase", "Encrypted Case (.veccase)",   "Password-protected AES-256-GCM archive"),
            };

            foreach (var (id, label, desc) in formats)
            {
                var row = new Grid();
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(175) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                var lbl = new TextBlock { Text = label, FontWeight = FontWeights.SemiBold, FontSize = 12, Foreground = textPri };
                var dsc = new TextBlock { Text = desc, FontSize = 11.5, Foreground = textSec, TextTrimming = TextTrimming.CharacterEllipsis };
                Grid.SetColumn(lbl, 0);
                Grid.SetColumn(dsc, 1);
                row.Children.Add(lbl);
                row.Children.Add(dsc);

                var b = new Button
                {
                    Content                    = row,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch,
                    Style                      = Application.Current?.TryFindResource("BtnGhost") as Style,
                    Padding                    = new Thickness(12, 8, 12, 8),
                    Margin                     = new Thickness(0, 0, 0, 6),
                };
                b.Click += (_, _) => { chosen = id; win.DialogResult = true; win.Close(); };
                stack.Children.Add(b);
            }

            var cancel = new Button
            {
                Content             = "Cancel",
                Style               = Application.Current?.TryFindResource("BtnGhost") as Style,
                Padding             = new Thickness(14, 7, 14, 7),
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin              = new Thickness(0, 6, 0, 0),
            };
            cancel.Click += (_, _) => { win.DialogResult = false; win.Close(); };
            stack.Children.Add(cancel);

            win.KeyDown += (_, e) => { if (e.Key == Key.Escape) { win.DialogResult = false; win.Close(); } };
            win.Content = new Border { Background = bgSurface, BorderBrush = border, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(6, 0, 6, 6), Padding = new Thickness(22, 18, 22, 18), Child = stack };
            return win.ShowDialog() == true ? chosen : null;
        }

        public static string ShowUnsavedGuard()
        {
            var bgSurface = Application.Current?.TryFindResource("BgSurface") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0x0C, 0x0D, 0x12));
            var border    = Application.Current?.TryFindResource("Border") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0x27, 0x27, 0x2A));
            var textPri   = Application.Current?.TryFindResource("TextPrimary") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0xF4, 0xF4, 0xF5));
            var textSec   = Application.Current?.TryFindResource("TextSecondary") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0xB4, 0xB4, 0xBE));

            string choice = "cancel";
            var win = new Window
            {
                Title                 = "Unsaved Investigation",
                Width                 = 480,
                SizeToContent         = System.Windows.SizeToContent.Height,
                WindowStyle           = WindowStyle.None,
                AllowsTransparency    = true,
                Background            = Brushes.Transparent,
                ResizeMode            = ResizeMode.NoResize,
                ShowInTaskbar         = false,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Owner                 = Application.Current?.MainWindow,
            };

            var stack = new StackPanel();
            stack.Children.Add(new TextBlock { Text = "Unsaved Scan Results", FontSize = 15, FontWeight = FontWeights.SemiBold, Foreground = textPri, Margin = new Thickness(0, 0, 0, 8) });
            stack.Children.Add(new TextBlock { Text = "You have unexported findings from the current scan. Save them before closing?", FontSize = 12.5, Foreground = textSec, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 18) });

            var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            void AddBtn(string label, string tag, string styleKey)
            {
                var b = new Button { Content = label, Style = Application.Current?.TryFindResource(styleKey) as Style, Padding = new Thickness(12, 7, 12, 7), Margin = new Thickness(0, 0, 6, 0) };
                b.Click += (_, _) => { choice = tag; win.Close(); };
                row.Children.Add(b);
            }
            AddBtn("Cancel", "cancel", "BtnGhost");
            AddBtn("Discard", "discard", "BtnDanger");
            AddBtn("Export TXT", "txt", "BtnGhost");
            AddBtn("Save .veccase", "case", "BtnPrimary");

            stack.Children.Add(row);
            win.Content = new Border { Background = bgSurface, BorderBrush = border, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(6, 0, 6, 6), Padding = new Thickness(22, 18, 22, 18), Child = stack };
            win.ShowDialog();
            return choice;
        }

        /// <summary>
        /// Custom Drift Monitor interval picker returning hours (6, 12, 24, 168), 0 to stop watching, or -1 if cancelled.
        /// </summary>
        public static int ShowWatchIntervalPicker(string target, MonitorEntry? existing)
        {
            var bgSurface = Application.Current?.TryFindResource("BgSurface") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0x0C, 0x0D, 0x12));
            var border    = Application.Current?.TryFindResource("Border") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0x27, 0x27, 0x2A));
            var textPri   = Application.Current?.TryFindResource("TextPrimary") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0xF4, 0xF4, 0xF5));
            var textSec   = Application.Current?.TryFindResource("TextSecondary") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0xB4, 0xB4, 0xBE));
            var signal    = Application.Current?.TryFindResource("Signal") as System.Windows.Media.Brush
                            ?? new SolidColorBrush(Color.FromRgb(0x3B, 0x82, 0xF6));

            int chosen = -1;
            var win = new Window
            {
                Title                 = "Schedule Drift Watch",
                Width                 = 430,
                SizeToContent         = System.Windows.SizeToContent.Height,
                WindowStyle           = WindowStyle.None,
                AllowsTransparency    = true,
                Background            = Brushes.Transparent,
                ResizeMode            = ResizeMode.NoResize,
                ShowInTaskbar         = false,
                WindowStartupLocation = Application.Current?.MainWindow is { IsVisible: true } ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen,
                Owner                 = Application.Current?.MainWindow,
            };

            var stack = new StackPanel();
            stack.Children.Add(new Border { Height = 2, Background = signal, Margin = new Thickness(0, 0, 0, 12) });
            stack.Children.Add(new TextBlock { Text = $"Drift Monitor: {target}", FontSize = 15, FontWeight = FontWeights.SemiBold, Foreground = textPri, Margin = new Thickness(0, 0, 0, 6) });
            stack.Children.Add(new TextBlock { Text = "Run background passive checks and alert when new exposures appear or risk increases.", FontSize = 12, Foreground = textSec, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 14) });

            foreach (var (hrs, label) in new[] { (6, "Every 6 hours"), (12, "Every 12 hours"), (24, "Daily (24 hours)"), (168, "Weekly (7 days)") })
            {
                bool current = existing is not null && existing.Enabled && existing.IntervalHours == hrs;
                var b = new Button
                {
                    Content                    = current ? $"{label}  (Active)" : label,
                    HorizontalContentAlignment = HorizontalAlignment.Left,
                    Style                      = Application.Current?.TryFindResource(current ? "BtnPrimary" : "BtnGhost") as Style,
                    Padding                    = new Thickness(12, 8, 12, 8),
                    Margin                     = new Thickness(0, 0, 0, 6),
                };
                b.Click += (_, _) => { chosen = hrs; win.DialogResult = true; win.Close(); };
                stack.Children.Add(b);
            }

            var footer = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 8, 0, 0) };
            if (existing is not null)
            {
                var stopBtn = new Button { Content = "Remove Watch", Style = Application.Current?.TryFindResource("BtnDanger") as Style, Padding = new Thickness(12, 6, 12, 6), Margin = new Thickness(0, 0, 8, 0) };
                stopBtn.Click += (_, _) => { chosen = 0; win.DialogResult = true; win.Close(); };
                footer.Children.Add(stopBtn);
            }
            var cancelBtn = new Button { Content = "Cancel", Style = Application.Current?.TryFindResource("BtnGhost") as Style, Padding = new Thickness(14, 6, 14, 6) };
            cancelBtn.Click += (_, _) => { chosen = -1; win.DialogResult = false; win.Close(); };
            footer.Children.Add(cancelBtn);
            stack.Children.Add(footer);

            win.KeyDown += (_, e) => { if (e.Key == Key.Escape) { win.DialogResult = false; win.Close(); } };
            win.Content = new Border { Background = bgSurface, BorderBrush = border, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8, 2, 8, 8), Padding = new Thickness(22, 18, 22, 18), Child = stack };
            win.ShowDialog();
            return chosen;
        }
    }
}
