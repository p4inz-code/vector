namespace Vector
{
    /// <summary>
    /// Custom Vector-themed Open/Save File window replacing OS FileDialogs (P4INZ_RULES #1).
    /// Features Places sidebar, Lucide icons, size/date metadata, filter, editable path, and drag bar.
    /// </summary>
    public sealed class VectorSaveDialog : Window
    {
        private readonly Stack<string> _history = new();
        private string _currentDir;
        private readonly string _extension;
        private readonly bool _isOpenMode;
        private readonly TextBox _pathBox;
        private readonly TextBox _filterBox;
        private readonly TextBox _nameBox;
        private readonly ListBox _entries;

        public string? SelectedPath { get; private set; }

        private VectorSaveDialog(string title, string defaultFileName, string extension, bool isOpenMode = false)
        {
            _isOpenMode = isOpenMode;
            _extension  = extension.StartsWith('.') ? extension : "." + extension;
            _currentDir = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            if (!Directory.Exists(_currentDir))
                _currentDir = AppSettings.DataDir;

            Title                 = title;
            Width                 = 760;
            Height                = 500;
            WindowStyle           = WindowStyle.None;
            AllowsTransparency    = true;
            Background            = Brushes.Transparent;
            ResizeMode            = ResizeMode.NoResize;
            ShowInTaskbar         = false;
            UseLayoutRounding     = true;
            SnapsToDevicePixels   = true;
            WindowStartupLocation = Application.Current?.MainWindow is { IsVisible: true }
                ? WindowStartupLocation.CenterOwner
                : WindowStartupLocation.CenterScreen;

            if (Application.Current?.MainWindow is { IsVisible: true } owner && owner != this)
                Owner = owner;

            var bgDeep    = Res("BgDeep", Color.FromRgb(0x09, 0x09, 0x0B));
            var bgSurface = Res("BgSurface", Color.FromRgb(0x0C, 0x0D, 0x12));
            var bgCard    = Res("BgCard", Color.FromRgb(0x11, 0x12, 0x17));
            var bgElev    = Res("BgElevated", Color.FromRgb(0x18, 0x19, 0x20));
            var border    = Res("Border", Color.FromRgb(0x27, 0x27, 0x2A));
            var textPri   = Res("TextPrimary", Color.FromRgb(0xF4, 0xF4, 0xF5));
            var textSec   = Res("TextSecondary", Color.FromRgb(0xB4, 0xB4, 0xBE));
            var textMuted = Res("TextMuted", Color.FromRgb(0x8E, 0x8E, 0x98));

            var root = new Border
            {
                Background      = bgSurface,
                BorderBrush     = border,
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(6, 0, 6, 6),
            };

            var shell = new Grid();
            shell.RowDefinitions.Add(new RowDefinition { Height = new GridLength(40) }); // draggable header
            shell.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // body
            shell.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // footer

            // ── Draggable Header ──────────────────────────────────────────────
            var header = new Border
            {
                Background      = bgDeep,
                BorderBrush     = border,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding         = new Thickness(16, 0, 10, 0),
                CornerRadius    = new CornerRadius(6, 0, 0, 0),
            };
            header.MouseLeftButtonDown += (_, e) => { if (e.LeftButton == System.Windows.Input.MouseButtonState.Pressed) DragMove(); };

            var hdrGrid = new Grid();
            var hdrLeft = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            hdrLeft.Children.Add(new System.Windows.Shapes.Path
            {
                Style  = Application.Current?.TryFindResource("LucideIcon") as Style,
                Data   = Application.Current?.TryFindResource(_isOpenMode ? "LucideLock" : "LucideFolder") as System.Windows.Media.Geometry,
                Stroke = Res("Signal", Color.FromRgb(0x3B, 0x82, 0xF6)),
                Width  = 14,
                Height = 14,
                Margin = new Thickness(0, 0, 8, 0),
            });
            hdrLeft.Children.Add(new TextBlock
            {
                Text              = title,
                FontSize          = 13,
                FontWeight        = FontWeights.SemiBold,
                Foreground        = textPri,
                VerticalAlignment = VerticalAlignment.Center,
            });
            hdrGrid.Children.Add(hdrLeft);

            var btnClose = new Button
            {
                Content = new System.Windows.Shapes.Path
                {
                    Style  = Application.Current?.TryFindResource("LucideIcon") as Style,
                    Data   = Application.Current?.TryFindResource("LucideX") as System.Windows.Media.Geometry,
                    Stroke = textMuted,
                    Width  = 12,
                    Height = 12,
                },
                Style               = Application.Current?.TryFindResource("BtnGhost") as Style,
                BorderThickness     = new Thickness(0),
                Padding             = new Thickness(8, 6, 8, 6),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment   = VerticalAlignment.Center,
            };
            btnClose.Click += (_, _) => { DialogResult = false; Close(); };
            hdrGrid.Children.Add(btnClose);
            header.Child = hdrGrid;
            Grid.SetRow(header, 0);
            shell.Children.Add(header);

            // ── Body: Places Sidebar + File Browser ───────────────────────────
            var body = new Grid { Margin = new Thickness(16, 14, 16, 12) };
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(168) });
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // Sidebar (Quick Places)
            var placesCard = new Border
            {
                Background      = bgCard,
                BorderBrush     = border,
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(4),
                Padding         = new Thickness(8, 10, 8, 10),
            };
            var placesStack = new StackPanel();
            placesStack.Children.Add(new TextBlock
            {
                Text   = "QUICK ACCESS",
                Style  = Application.Current?.TryFindResource("Label") as Style,
                Margin = new Thickness(8, 0, 0, 8),
            });

            void AddPlace(string label, string? dir, bool isDrives = false)
            {
                if (!isDrives && (string.IsNullOrEmpty(dir) || !Directory.Exists(dir))) return;
                var b = new Button
                {
                    Content                    = label,
                    Style                      = Application.Current?.TryFindResource("BtnGhost") as Style,
                    BorderThickness            = new Thickness(0),
                    HorizontalContentAlignment = HorizontalAlignment.Left,
                    Padding                    = new Thickness(10, 7, 10, 7),
                    FontSize                   = 12,
                    Margin                     = new Thickness(0, 0, 0, 2),
                };
                b.Click += (_, _) =>
                {
                    if (isDrives) ShowDrives();
                    else if (dir is not null) NavigateTo(dir);
                };
                placesStack.Children.Add(b);
            }

            AddPlace("Documents", Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
            AddPlace("Desktop", Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            AddPlace("Downloads", Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"));
            AddPlace("Vector Data", AppSettings.DataDir);
            AddPlace("Workspaces", AppSettings.WorkspacesDir);
            AddPlace("This PC (Drives)", null, isDrives: true);

            placesCard.Child = placesStack;
            Grid.SetColumn(placesCard, 0);
            body.Children.Add(placesCard);

            // Right Browser Area
            var right = new Grid();
            right.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // nav + filter
            right.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // entries

            // Nav bar: Back, Up, Editable Path, Filter
            var nav = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            nav.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            nav.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            nav.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            nav.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });

            var btnBack = new Button
            {
                Content = new System.Windows.Shapes.Path
                {
                    Style  = Application.Current?.TryFindResource("LucideIcon") as Style,
                    Data   = Application.Current?.TryFindResource("LucideArrowLeft") as System.Windows.Media.Geometry,
                    Stroke = textSec,
                    Width  = 13,
                    Height = 13,
                },
                Style   = Application.Current?.TryFindResource("BtnGhost") as Style,
                Padding = new Thickness(9, 6, 9, 6),
                Margin  = new Thickness(0, 0, 6, 0),
                ToolTip = "Back",
            };
            btnBack.Click += (_, _) =>
            {
                if (_history.Count > 0) NavigateTo(_history.Pop(), pushHistory: false);
            };
            Grid.SetColumn(btnBack, 0);
            nav.Children.Add(btnBack);

            var btnUp = new Button
            {
                Content = new System.Windows.Shapes.Path
                {
                    Style  = Application.Current?.TryFindResource("LucideIcon") as Style,
                    Data   = Application.Current?.TryFindResource("LucideArrowUp") as System.Windows.Media.Geometry,
                    Stroke = textSec,
                    Width  = 13,
                    Height = 13,
                },
                Style   = Application.Current?.TryFindResource("BtnGhost") as Style,
                Padding = new Thickness(9, 6, 9, 6),
                Margin  = new Thickness(0, 0, 8, 0),
                ToolTip = "Up one level",
            };
            btnUp.Click += (_, _) =>
            {
                var parent = Directory.GetParent(_currentDir);
                if (parent is not null) NavigateTo(parent.FullName);
                else ShowDrives();
            };
            Grid.SetColumn(btnUp, 1);
            nav.Children.Add(btnUp);

            _pathBox = new TextBox
            {
                Text       = _currentDir,
                FontFamily = new System.Windows.Media.FontFamily("Cascadia Mono, Consolas"),
                FontSize   = 11.5,
                Height     = 32,
                Padding    = new Thickness(10, 0, 10, 0),
                Margin     = new Thickness(0, 0, 8, 0),
            };
            _pathBox.KeyDown += (_, e) =>
            {
                if (e.Key == Key.Enter)
                {
                    var p = _pathBox.Text.Trim();
                    if (Directory.Exists(p)) NavigateTo(p);
                    e.Handled = true;
                }
            };
            Grid.SetColumn(_pathBox, 2);
            nav.Children.Add(_pathBox);

            _filterBox = new TextBox
            {
                Tag      = "Filter...",
                FontSize = 11.5,
                Height   = 32,
                Padding  = new Thickness(10, 0, 10, 0),
            };
            _filterBox.TextChanged += (_, _) => RefreshEntries();
            Grid.SetColumn(_filterBox, 3);
            nav.Children.Add(_filterBox);

            Grid.SetRow(nav, 0);
            right.Children.Add(nav);

            // Directory / File list with rich custom rows
            var listBorder = new Border
            {
                Background      = bgCard,
                BorderBrush     = border,
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(4),
            };
            _entries = new ListBox
            {
                Background                 = Brushes.Transparent,
                BorderThickness            = new Thickness(0),
                Foreground                 = textPri,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                Padding                    = new Thickness(4),
            };
            _entries.MouseDoubleClick += (_, _) => OpenSelectedEntry();
            _entries.SelectionChanged += (_, _) =>
            {
                if (_entries.SelectedItem is ListBoxItem lbi && lbi.Tag is FileEntry fe && !fe.IsDir && _nameBox is not null)
                    _nameBox.Text = fe.Name;
            };
            listBorder.Child = _entries;
            Grid.SetRow(listBorder, 1);
            right.Children.Add(listBorder);

            Grid.SetColumn(right, 2);
            body.Children.Add(right);
            Grid.SetRow(body, 1);
            shell.Children.Add(body);

            // ── Footer: Filename + Filter Badge + Action Buttons ──────────────
            var footer = new Border
            {
                Background      = bgElev,
                BorderBrush     = border,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding         = new Thickness(16, 12, 16, 14),
                CornerRadius    = new CornerRadius(0, 0, 6, 6),
            };

            var footGrid = new Grid();
            footGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            footGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            footGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var nameLbl = new TextBlock
            {
                Text              = "FILE NAME",
                Style             = Application.Current?.TryFindResource("Label") as Style,
                VerticalAlignment = VerticalAlignment.Center,
                Margin            = new Thickness(0, 0, 12, 0),
            };
            Grid.SetColumn(nameLbl, 0);
            footGrid.Children.Add(nameLbl);

            var cleanDefault = string.IsNullOrWhiteSpace(defaultFileName)
                ? string.Empty
                : (defaultFileName.EndsWith(_extension, StringComparison.OrdinalIgnoreCase)
                    ? defaultFileName
                    : defaultFileName + _extension);
            _nameBox = new TextBox
            {
                Text       = cleanDefault,
                FontFamily = new System.Windows.Media.FontFamily("Cascadia Mono, Consolas"),
                FontSize   = 12,
                Height     = 34,
                Margin     = new Thickness(0, 0, 14, 0),
            };
            Grid.SetColumn(_nameBox, 1);
            footGrid.Children.Add(_nameBox);

            var actions = new StackPanel
            {
                Orientation         = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
            };
            var extTag = new Border
            {
                Background      = bgCard,
                BorderBrush     = border,
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(4),
                Padding         = new Thickness(10, 0, 10, 0),
                Height          = 34,
                Margin          = new Thickness(0, 0, 10, 0),
                Child = new TextBlock
                {
                    Text              = $"*{_extension}",
                    FontFamily        = new System.Windows.Media.FontFamily("Cascadia Mono, Consolas"),
                    FontSize          = 11.5,
                    Foreground        = textSec,
                    VerticalAlignment = VerticalAlignment.Center,
                },
            };
            actions.Children.Add(extTag);

            var btnCancel = new Button
            {
                Content = "Cancel",
                Style   = Application.Current?.TryFindResource("BtnGhost") as Style,
                Padding = new Thickness(16, 7, 16, 7),
                Height  = 34,
                Margin  = new Thickness(0, 0, 8, 0),
            };
            btnCancel.Click += (_, _) => { DialogResult = false; Close(); };
            actions.Children.Add(btnCancel);

            var btnConfirm = new Button
            {
                Content = _isOpenMode ? "Open" : "Save",
                Style   = Application.Current?.TryFindResource("BtnPrimary") as Style,
                Padding = new Thickness(20, 7, 20, 7),
                Height  = 34,
            };
            btnConfirm.Click += (_, _) => ConfirmSave();
            actions.Children.Add(btnConfirm);

            Grid.SetColumn(actions, 2);
            footGrid.Children.Add(actions);
            footer.Child = footGrid;
            Grid.SetRow(footer, 2);
            shell.Children.Add(footer);

            root.Child = shell;
            Content    = root;

            KeyDown += (_, e) =>
            {
                if (e.Key == Key.Escape) { DialogResult = false; Close(); }
                else if (e.Key == Key.Enter && !_pathBox.IsFocused) ConfirmSave();
            };

            RefreshEntries();
        }

        private void NavigateTo(string dir, bool pushHistory = true)
        {
            if (!Directory.Exists(dir)) return;
            if (pushHistory && !string.Equals(_currentDir, dir, StringComparison.OrdinalIgnoreCase))
                _history.Push(_currentDir);
            _currentDir   = dir;
            _pathBox.Text = dir;
            RefreshEntries();
        }

        private void ShowDrives()
        {
            _entries.Items.Clear();
            _pathBox.Text = "Drives";
            foreach (var d in DriveInfo.GetDrives().Where(x => x.IsReady))
                _entries.Items.Add(MakeRow(new FileEntry(d.Name, d.Name, true, string.Empty, "Drive")));
        }

        private void RefreshEntries()
        {
            _entries.Items.Clear();
            var filter = _filterBox?.Text.Trim() ?? string.Empty;
            try
            {
                foreach (var d in Directory.GetDirectories(_currentDir).OrderBy(x => x))
                {
                    var name = Path.GetFileName(d);
                    if (!string.IsNullOrEmpty(filter) && !name.Contains(filter, StringComparison.OrdinalIgnoreCase))
                        continue;
                    var dt = Directory.GetLastWriteTime(d).ToString("dd MMM yyyy");
                    _entries.Items.Add(MakeRow(new FileEntry(name, d, true, string.Empty, dt)));
                }

                foreach (var f in Directory.GetFiles(_currentDir, $"*{_extension}").OrderBy(x => x))
                {
                    var name = Path.GetFileName(f);
                    if (!string.IsNullOrEmpty(filter) && !name.Contains(filter, StringComparison.OrdinalIgnoreCase))
                        continue;
                    var fi = new FileInfo(f);
                    var sz = fi.Length < 1024 ? $"{fi.Length} B" : $"{fi.Length / 1024.0:F1} KB";
                    var dt = fi.LastWriteTime.ToString("dd MMM yyyy");
                    _entries.Items.Add(MakeRow(new FileEntry(name, f, false, sz, dt)));
                }
            }
            catch { }
        }

        private ListBoxItem MakeRow(FileEntry fe)
        {
            var row = new Grid { Margin = new Thickness(4, 3, 4, 3) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(76) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(95) });

            var iconKey = fe.IsDir
                ? "LucideFolder"
                : (_extension.Equals(".veccase", StringComparison.OrdinalIgnoreCase) ? "LucideLock" : "LucideInfo");
            var iconStroke = fe.IsDir
                ? Res("Signal", Color.FromRgb(0x3B, 0x82, 0xF6))
                : Res("Teal", Color.FromRgb(0x10, 0xB9, 0x81));

            var ico = new System.Windows.Shapes.Path
            {
                Style             = Application.Current?.TryFindResource("LucideIcon") as Style,
                Data              = Application.Current?.TryFindResource(iconKey) as System.Windows.Media.Geometry,
                Stroke            = iconStroke,
                Width             = 13,
                Height            = 13,
                VerticalAlignment = VerticalAlignment.Center,
            };
            Grid.SetColumn(ico, 0);
            row.Children.Add(ico);

            var nameTxt = new TextBlock
            {
                Text              = fe.Display,
                FontSize          = 12.5,
                FontWeight        = fe.IsDir ? FontWeights.Medium : FontWeights.Normal,
                Foreground        = Res("TextPrimary", Color.FromRgb(0xF4, 0xF4, 0xF5)),
                TextTrimming      = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center,
            };
            Grid.SetColumn(nameTxt, 1);
            row.Children.Add(nameTxt);

            var szTxt = new TextBlock
            {
                Text                = fe.SizeText,
                FontFamily          = new System.Windows.Media.FontFamily("Cascadia Mono, Consolas"),
                FontSize            = 11,
                Foreground          = Res("TextMuted", Color.FromRgb(0x8E, 0x8E, 0x98)),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment   = VerticalAlignment.Center,
            };
            Grid.SetColumn(szTxt, 2);
            row.Children.Add(szTxt);

            var dtTxt = new TextBlock
            {
                Text                = fe.DateText,
                FontSize            = 11,
                Foreground          = Res("TextMuted", Color.FromRgb(0x8E, 0x8E, 0x98)),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment   = VerticalAlignment.Center,
            };
            Grid.SetColumn(dtTxt, 3);
            row.Children.Add(dtTxt);

            return new ListBoxItem { Content = row, Tag = fe };
        }

        private void OpenSelectedEntry()
        {
            if (_entries.SelectedItem is not ListBoxItem lbi || lbi.Tag is not FileEntry fe) return;
            if (fe.IsDir) NavigateTo(fe.FullPath);
            else { _nameBox.Text = fe.Name; ConfirmSave(); }
        }

        private void ConfirmSave()
        {
            var name = _nameBox.Text.Trim();
            if (string.IsNullOrEmpty(name)) return;
            if (!name.EndsWith(_extension, StringComparison.OrdinalIgnoreCase))
                name += _extension;

            var full = Path.Combine(_currentDir, name);
            if (_isOpenMode)
            {
                if (!File.Exists(full))
                {
                    ToastService.Show($"File not found: {name}", ToastKind.Warn);
                    return;
                }
            }
            else if (File.Exists(full))
            {
                if (!VectorDialog.ShowConfirm($"Overwrite existing file \"{name}\"?", "Confirm Overwrite", "Overwrite", DialogTone.Warn))
                    return;
            }
            SelectedPath = full;
            DialogResult = true;
            Close();
        }

        private static System.Windows.Media.Brush Res(string key, Color fallback)
            => (System.Windows.Media.Brush?)Application.Current?.TryFindResource(key)
               ?? new SolidColorBrush(fallback);

        private sealed record FileEntry(string Display, string FullPath, bool IsDir, string SizeText, string DateText)
        {
            public string Name => Path.GetFileName(FullPath);
        }

        public static string? ShowSave(string title, string defaultFileName, string extension)
        {
            var dlg = new VectorSaveDialog(title, defaultFileName, extension, isOpenMode: false);
            return dlg.ShowDialog() == true ? dlg.SelectedPath : null;
        }

        public static string? ShowOpen(string title, string extension)
        {
            var dlg = new VectorSaveDialog(title, string.Empty, extension, isOpenMode: true);
            return dlg.ShowDialog() == true ? dlg.SelectedPath : null;
        }
    }
}
