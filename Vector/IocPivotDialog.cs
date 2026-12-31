using System.Windows.Controls;

namespace Vector
{
    public enum IocPivotAction { None, PivotScan, AddToBatch }

    public sealed record IocPivotDecision(IocPivotAction Action, string TargetValue);

    /// <summary>
    /// Custom Graphite & Cobalt IOC Pivot modal allowing keyboard navigation and 1-click Pivot/Batch/Copy.
    /// </summary>
    public sealed class IocPivotDialog : Window
    {
        private readonly IocSummary _summary;
        private readonly StackPanel _listPanel = new();
        private string _activeTab = "hosts";

        public IocPivotDecision Decision { get; private set; } = new(IocPivotAction.None, string.Empty);

        private IocPivotDialog(IocSummary summary)
        {
            _summary = summary;
            Title                 = "IOC Pivot & Extraction";
            Width                 = 660;
            Height                = 480;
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

            var bgSurface = Res("BgSurface", Color.FromRgb(0x0C, 0x0D, 0x12));
            var bgElev    = Res("BgElevated", Color.FromRgb(0x18, 0x19, 0x20));
            var border    = Res("Border", Color.FromRgb(0x27, 0x27, 0x2A));
            var signal    = Res("Signal", Color.FromRgb(0x3B, 0x82, 0xF6));
            var textPri   = Res("TextPrimary", Color.FromRgb(0xF4, 0xF4, 0xF5));
            var textSec   = Res("TextSecondary", Color.FromRgb(0xB4, 0xB4, 0xBE));
            var textMuted = Res("TextMuted", Color.FromRgb(0x8E, 0x8E, 0x98));

            var outer = new Grid();
            outer.RowDefinitions.Add(new RowDefinition { Height = new GridLength(2) });
            outer.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            outer.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            outer.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            outer.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var rule = new Border { Height = 2, Background = signal };
            Grid.SetRow(rule, 0);
            outer.Children.Add(rule);

            // Header
            var head = new Grid { Margin = new Thickness(20, 14, 16, 10) };
            head.Children.Add(new TextBlock
            {
                Text       = $"Extracted Indicators ({summary.TotalCount})",
                FontSize   = 15,
                FontWeight = FontWeights.SemiBold,
                Foreground = textPri,
                VerticalAlignment = VerticalAlignment.Center,
            });
            var closeBtn = new Button
            {
                Content             = "Close",
                Style               = Application.Current?.TryFindResource("BtnGhost") as Style,
                Padding             = new Thickness(10, 4, 10, 4),
                HorizontalAlignment = HorizontalAlignment.Right,
                FontSize            = 11.5,
            };
            closeBtn.Click += (_, _) => { DialogResult = false; Close(); };
            head.Children.Add(closeBtn);
            Grid.SetRow(head, 1);
            outer.Children.Add(head);

            // Category Tabs
            var tabBar = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Margin      = new Thickness(20, 0, 20, 10),
            };
            Button MakeTab(string key, string label, int count)
            {
                var b = new Button
                {
                    Content    = $"{label} ({count})",
                    Style      = Application.Current?.TryFindResource("BtnGhost") as Style,
                    Padding    = new Thickness(10, 5, 10, 5),
                    FontSize   = 11.5,
                    Margin     = new Thickness(0, 0, 6, 0),
                    Tag        = key,
                };
                b.Click += (_, _) => { _activeTab = key; RenderList(); };
                return b;
            }
            tabBar.Children.Add(MakeTab("hosts",  "Hosts",  summary.Hosts.Count));
            tabBar.Children.Add(MakeTab("ips",    "IPs",    summary.Ips.Count));
            tabBar.Children.Add(MakeTab("cves",   "CVEs",   summary.Cves.Count));
            tabBar.Children.Add(MakeTab("emails", "Emails", summary.Emails.Count));
            Grid.SetRow(tabBar, 2);
            outer.Children.Add(tabBar);

            // Scroll List
            var scroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Margin                      = new Thickness(20, 0, 20, 12),
                Background                  = bgElev,
                Content                     = _listPanel,
            };
            var listFrame = new Border
            {
                Background      = bgElev,
                BorderBrush     = border,
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(6, 2, 6, 6),
                Margin          = new Thickness(20, 0, 20, 12),
                Child           = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Content = _listPanel },
            };
            Grid.SetRow(listFrame, 3);
            outer.Children.Add(listFrame);

            // Footer
            var footer = new Grid { Margin = new Thickness(20, 0, 20, 16) };
            footer.Children.Add(new TextBlock
            {
                Text              = "Select a host or IP to launch a follow-up scan or append to batch.",
                FontSize          = 11.5,
                Foreground        = textMuted,
                VerticalAlignment = VerticalAlignment.Center,
            });
            var copyAll = new Button
            {
                Content             = "Copy All IOCs",
                Style               = Application.Current?.TryFindResource("BtnPrimary") as Style,
                Padding             = new Thickness(14, 7, 14, 7),
                HorizontalAlignment = HorizontalAlignment.Right,
                FontSize            = 12,
            };
            copyAll.Click += (_, _) =>
            {
                System.Windows.Clipboard.SetText(summary.FormatText());
                ToastService.Show("Copied all extracted IOCs.", ToastKind.Info);
            };
            footer.Children.Add(copyAll);
            Grid.SetRow(footer, 4);
            outer.Children.Add(footer);

            Content = new Border
            {
                Background      = bgSurface,
                BorderBrush     = border,
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(8, 2, 8, 8),
                Child           = outer,
            };

            KeyDown += (_, e) => { if (e.Key == Key.Escape) { DialogResult = false; Close(); } };
            RenderList();
        }

        private void RenderList()
        {
            _listPanel.Children.Clear();
            var items = _activeTab switch
            {
                "ips"    => _summary.Ips,
                "cves"   => _summary.Cves,
                "emails" => _summary.Emails,
                _        => _summary.Hosts,
            };

            bool pivotable = _activeTab is "hosts" or "ips";
            var border  = Res("Border", Color.FromRgb(0x27, 0x27, 0x2A));
            var textPri = Res("TextPrimary", Color.FromRgb(0xF4, 0xF4, 0xF5));
            var textMut = Res("TextMuted", Color.FromRgb(0x8E, 0x8E, 0x98));

            if (items.Count == 0)
            {
                _listPanel.Children.Add(new TextBlock
                {
                    Text       = "No indicators extracted in this category.",
                    FontSize   = 12,
                    Foreground = textMut,
                    Margin     = new Thickness(16, 20, 16, 20),
                });
                return;
            }

            foreach (var item in items)
            {
                var row = new Grid();
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var txt = new TextBlock
                {
                    Text              = item,
                    FontFamily        = new System.Windows.Media.FontFamily("Cascadia Mono, Consolas"),
                    FontSize          = 12.5,
                    Foreground        = textPri,
                    VerticalAlignment = VerticalAlignment.Center,
                    TextTrimming      = TextTrimming.CharacterEllipsis,
                };
                Grid.SetColumn(txt, 0);
                row.Children.Add(txt);

                var btns = new StackPanel { Orientation = Orientation.Horizontal };
                if (pivotable)
                {
                    var pivotBtn = new Button
                    {
                        Content  = "Pivot Scan",
                        Style    = Application.Current?.TryFindResource("BtnPrimary") as Style,
                        Padding  = new Thickness(10, 4, 10, 4),
                        FontSize = 11,
                        Margin   = new Thickness(0, 0, 6, 0),
                    };
                    pivotBtn.Click += (_, _) =>
                    {
                        Decision     = new IocPivotDecision(IocPivotAction.PivotScan, item);
                        DialogResult = true;
                        Close();
                    };
                    btns.Children.Add(pivotBtn);

                    var batchBtn = new Button
                    {
                        Content  = "+ Batch",
                        Style    = Application.Current?.TryFindResource("BtnGhost") as Style,
                        Padding  = new Thickness(8, 4, 8, 4),
                        FontSize = 11,
                        Margin   = new Thickness(0, 0, 6, 0),
                    };
                    batchBtn.Click += (_, _) =>
                    {
                        Decision     = new IocPivotDecision(IocPivotAction.AddToBatch, item);
                        DialogResult = true;
                        Close();
                    };
                    btns.Children.Add(batchBtn);
                }

                var copyBtn = new Button
                {
                    Content  = "Copy",
                    Style    = Application.Current?.TryFindResource("BtnGhost") as Style,
                    Padding  = new Thickness(8, 4, 8, 4),
                    FontSize = 11,
                };
                copyBtn.Click += (_, _) =>
                {
                    System.Windows.Clipboard.SetText(item);
                    ToastService.Show($"Copied {item}", ToastKind.Info);
                };
                btns.Children.Add(copyBtn);

                Grid.SetColumn(btns, 1);
                row.Children.Add(btns);

                _listPanel.Children.Add(new Border
                {
                    BorderBrush     = border,
                    BorderThickness = new Thickness(0, 0, 0, 1),
                    Padding         = new Thickness(12, 8, 12, 8),
                    Child           = row,
                });
            }
        }

        public static IocPivotDecision Show(IocSummary summary, Window? owner = null)
        {
            var dlg = new IocPivotDialog(summary);
            if (owner is not null) dlg.Owner = owner;
            return dlg.ShowDialog() == true ? dlg.Decision : new IocPivotDecision(IocPivotAction.None, string.Empty);
        }

        private static SolidColorBrush Res(string key, Color fallback)
            => Application.Current?.TryFindResource(key) as SolidColorBrush ?? new SolidColorBrush(fallback);
    }
}
