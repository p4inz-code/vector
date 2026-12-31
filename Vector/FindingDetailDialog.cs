using MediaColor = System.Windows.Media.Color;

namespace Vector
{
    public class FindingDetailDialog : Window
    {
        public FindingDetailDialog(ScanFinding f)
        {
            Title                 = f.Title;
            Width                 = 600;
            Height                = 500;
            WindowStyle           = WindowStyle.None;
            AllowsTransparency    = true;
            Background            = Brushes.Transparent;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            ResizeMode            = ResizeMode.NoResize;

            var outer = new Border
            {
                Background      = Res("BgSurface", MediaColor.FromRgb(0x15, 0x18, 0x1F)),
                BorderBrush     = Res("Border", MediaColor.FromRgb(0x26, 0x2C, 0x38)),
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(6, 0, 6, 6),
            };

            var rootGrid = new Grid();

            // Top accent line colour-coded by severity
            rootGrid.Children.Add(new Border
            {
                Height              = 2,
                VerticalAlignment   = VerticalAlignment.Top,
                Background          = f.SeverityColor,
                CornerRadius        = new CornerRadius(12, 12, 0, 0),
                Opacity             = 0.85,
            });

            var grid = new Grid { Margin = new Thickness(28, 30, 28, 24) };
            for (int i = 0; i < 4; i++)
                grid.RowDefinitions.Add(new RowDefinition
                    { Height = i == 2 ? new GridLength(1, GridUnitType.Star) : GridLength.Auto });

            // Header
            var header = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
            header.Children.Add(new Border
            {
                Background    = f.SeverityBg,
                CornerRadius  = new CornerRadius(5),
                Padding       = new Thickness(9, 4, 9, 4),
                VerticalAlignment = VerticalAlignment.Top,
                Margin        = new Thickness(0, 2, 14, 0),
                Child         = new TextBlock
                {
                    Text = f.SeverityShort, FontSize = 11,
                    FontWeight = FontWeights.Bold, Foreground = f.SeverityColor,
                },
            });
            header.Children.Add(new TextBlock
            {
                Text = f.Title, FontSize = 17, FontWeight = FontWeights.SemiBold,
                Foreground = Res("TextPrimary", MediaColor.FromRgb(0xF1, 0xF5, 0xF9)),
                TextWrapping = TextWrapping.Wrap, MaxWidth = 470,
            });
            Grid.SetRow(header, 0);

            // Meta pills
            var meta = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 18) };
            AddPill(meta, "Module", f.Module);
            AddPill(meta, "Time", f.Time.ToString("HH:mm:ss"));
            AddPill(meta, "Severity", f.Severity.ToString());
            Grid.SetRow(meta, 1);

            // Body scroll
            var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            var body   = new StackPanel();
            AddSection(body, "DESCRIPTION", f.Detail);
            if (!string.IsNullOrWhiteSpace(f.Fix))
                AddFixBox(body, f.Fix);
            scroll.Content = body;
            Grid.SetRow(scroll, 2);

            // Close & Copy buttons
            var actions = MakeActionButtons(f);
            Grid.SetRow(actions, 3);

            grid.Children.Add(header);
            grid.Children.Add(meta);
            grid.Children.Add(scroll);
            grid.Children.Add(actions);

            rootGrid.Children.Add(grid);
            outer.Child = rootGrid;
            Content     = outer;
        }

        private static System.Windows.Media.Brush Res(string key, MediaColor fallback)
            => (System.Windows.Media.Brush?)Application.Current?.TryFindResource(key)
               ?? new SolidColorBrush(fallback);

        private static void AddPill(StackPanel parent, string label, string val)
        {
            parent.Children.Add(new Border
            {
                Background    = Res("BgElevated", MediaColor.FromRgb(0x23, 0x28, 0x34)),
                CornerRadius  = new CornerRadius(4),
                Padding       = new Thickness(8, 3, 8, 3),
                Margin        = new Thickness(0, 0, 8, 0),
                Child = new TextBlock
                {
                    Text       = $"{label}: {val}",
                    FontSize   = 10, FontWeight = FontWeights.Medium,
                    Foreground = Res("TextSecondary", MediaColor.FromRgb(0xA0, 0xA8, 0xB8)),
                },
            });
        }

        private static void AddSection(StackPanel parent, string heading, string text)
        {
            parent.Children.Add(new TextBlock
            {
                Text       = heading,
                FontSize   = 10, FontWeight = FontWeights.SemiBold,
                Foreground = Res("TextMuted", MediaColor.FromRgb(0x7E, 0x86, 0x98)),
                Margin     = new Thickness(0, 0, 0, 8),
            });
            parent.Children.Add(new TextBlock
            {
                Text         = text, FontSize = 13, LineHeight = 21,
                Foreground   = Res("TextSecondary", MediaColor.FromRgb(0xA0, 0xA8, 0xB8)),
                TextWrapping = TextWrapping.Wrap,
            });
        }

        private static void AddFixBox(StackPanel parent, string fix)
        {
            var box = new Border
            {
                Background      = Res("TealSubtle", MediaColor.FromRgb(0x0E, 0x26, 0x20)),
                BorderBrush     = Res("Teal", MediaColor.FromRgb(0x10, 0xB9, 0x81)),
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(4, 0, 4, 4),
                Padding         = new Thickness(14, 12, 14, 12),
                Margin          = new Thickness(0, 18, 0, 0),
            };
            var inner = new StackPanel();
            inner.Children.Add(new TextBlock
            {
                Text       = "RECOMMENDED FIX", FontSize = 10,
                FontWeight = FontWeights.SemiBold,
                Foreground = Res("Teal", MediaColor.FromRgb(0x10, 0xB9, 0x81)),
                Margin     = new Thickness(0, 0, 0, 8),
            });
            inner.Children.Add(new TextBlock
            {
                Text         = fix, FontSize = 13, LineHeight = 20,
                Foreground   = Res("TextSecondary", MediaColor.FromRgb(0xA0, 0xA8, 0xB8)),
                TextWrapping = TextWrapping.Wrap,
            });
            box.Child = inner;
            parent.Children.Add(box);
        }

        private StackPanel MakeActionButtons(ScanFinding f)
        {
            var row = new StackPanel
            {
                Orientation         = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin              = new Thickness(0, 18, 0, 0),
            };

            var copyBtn = new Button
            {
                Content = "Copy",
                Style   = Application.Current?.TryFindResource("BtnGhost") as Style,
                Margin  = new Thickness(0, 0, 8, 0),
                Width   = 90,
                Height  = 36,
                FontSize = 13,
            };
            copyBtn.Click += (_, _) =>
            {
                var text = $"[{f.Severity}] {f.Title} ({f.Module})\n\n{f.Detail}"
                         + (string.IsNullOrWhiteSpace(f.Fix) ? "" : $"\n\nFix: {f.Fix}");
                System.Windows.Clipboard.SetText(text);
                ToastService.Show("Copied finding to clipboard.", ToastKind.Info);
            };
            row.Children.Add(copyBtn);

            var closeBtn = new Button
            {
                Content  = "Close",
                Style    = Application.Current?.TryFindResource("BtnPrimary") as Style,
                Width    = 90,
                Height   = 36,
                FontSize = 13,
            };
            closeBtn.Click += (_, _) => Close();
            row.Children.Add(closeBtn);
            return row;
        }
    }
}
