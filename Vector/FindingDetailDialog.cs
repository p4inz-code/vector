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
                Background      = new SolidColorBrush(MediaColor.FromRgb(0x11, 0x11, 0x16)),
                BorderBrush     = new SolidColorBrush(MediaColor.FromRgb(0x22, 0x22, 0x2E)),
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(12),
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
                Foreground = new SolidColorBrush(MediaColor.FromRgb(0xF1, 0xF0, 0xF7)),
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

            // Close button
            var close = MakeCloseButton();
            Grid.SetRow(close, 3);

            grid.Children.Add(header);
            grid.Children.Add(meta);
            grid.Children.Add(scroll);
            grid.Children.Add(close);

            rootGrid.Children.Add(grid);
            outer.Child = rootGrid;
            Content     = outer;
        }

        private static void AddPill(StackPanel parent, string label, string val)
        {
            parent.Children.Add(new Border
            {
                Background    = new SolidColorBrush(MediaColor.FromRgb(0x1E, 0x1E, 0x28)),
                CornerRadius  = new CornerRadius(4),
                Padding       = new Thickness(8, 3, 8, 3),
                Margin        = new Thickness(0, 0, 8, 0),
                Child = new TextBlock
                {
                    Text       = $"{label}: {val}",
                    FontSize   = 10, FontWeight = FontWeights.Medium,
                    Foreground = new SolidColorBrush(MediaColor.FromRgb(0x6B, 0x6A, 0x7E)),
                },
            });
        }

        private static void AddSection(StackPanel parent, string heading, string text)
        {
            parent.Children.Add(new TextBlock
            {
                Text       = heading,
                FontSize   = 10, FontWeight = FontWeights.SemiBold,
                Foreground = new SolidColorBrush(MediaColor.FromRgb(0x4E, 0x4D, 0x5E)),
                Margin     = new Thickness(0, 0, 0, 8),
            });
            parent.Children.Add(new TextBlock
            {
                Text         = text, FontSize = 13, LineHeight = 21,
                Foreground   = new SolidColorBrush(MediaColor.FromRgb(0x8B, 0x8A, 0x9B)),
                TextWrapping = TextWrapping.Wrap,
            });
        }

        private static void AddFixBox(StackPanel parent, string fix)
        {
            var box = new Border
            {
                Background      = new SolidColorBrush(MediaColor.FromRgb(0x0E, 0x24, 0x20)),
                BorderBrush     = new SolidColorBrush(MediaColor.FromRgb(0x10, 0xB9, 0x81)),
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(8),
                Padding         = new Thickness(14, 12, 14, 12),
                Margin          = new Thickness(0, 18, 0, 0),
            };
            var inner = new StackPanel();
            inner.Children.Add(new TextBlock
            {
                Text       = "RECOMMENDED FIX", FontSize = 10,
                FontWeight = FontWeights.SemiBold,
                Foreground = new SolidColorBrush(MediaColor.FromRgb(0x10, 0xB9, 0x81)),
                Margin     = new Thickness(0, 0, 0, 8),
            });
            inner.Children.Add(new TextBlock
            {
                Text         = fix, FontSize = 13, LineHeight = 20,
                Foreground   = new SolidColorBrush(MediaColor.FromRgb(0x8B, 0x8A, 0x9B)),
                TextWrapping = TextWrapping.Wrap,
            });
            box.Child = inner;
            parent.Children.Add(box);
        }

        private Button MakeCloseButton()
        {
            var btn = new Button
            {
                Content             = "Close",
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin              = new Thickness(0, 18, 0, 0),
                Width = 90, Height = 38, FontSize = 13,
                Cursor              = System.Windows.Input.Cursors.Hand,
                Background          = new SolidColorBrush(MediaColor.FromRgb(0x1E, 0x1E, 0x28)),
                Foreground          = new SolidColorBrush(MediaColor.FromRgb(0x8B, 0x8A, 0x9B)),
                BorderBrush         = new SolidColorBrush(MediaColor.FromRgb(0x22, 0x22, 0x2E)),
                BorderThickness     = new Thickness(1),
            };
            btn.Click += (_, _) => Close();
            return btn;
        }
    }
}
