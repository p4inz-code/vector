namespace Vector
{
    /// <summary>
    /// Custom Vector-themed Save File window replacing OS SaveFileDialog (P4INZ_RULES #1).
    /// </summary>
    public sealed class VectorSaveDialog : Window
    {
        private readonly Stack<string> _history = new();
        private string _currentDir;
        private readonly string _extension;
        private readonly TextBox _pathBox;
        private readonly TextBox _nameBox;
        private readonly ListBox _entries;

        public string? SelectedPath { get; private set; }

        private VectorSaveDialog(string title, string defaultFileName, string extension)
        {
            _extension  = extension.StartsWith('.') ? extension : "." + extension;
            _currentDir = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            if (!Directory.Exists(_currentDir))
                _currentDir = AppSettings.DataDir;

            Title                 = title;
            Width                 = 620;
            Height                = 460;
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

            var bgSurface = Res("BgSurface", Color.FromRgb(0x15, 0x18, 0x1F));
            var bgCard    = Res("BgCard", Color.FromRgb(0x1B, 0x1F, 0x28));
            var border    = Res("Border", Color.FromRgb(0x26, 0x2C, 0x38));
            var textPri   = Res("TextPrimary", Color.FromRgb(0xF1, 0xF5, 0xF9));
            var textSec   = Res("TextSecondary", Color.FromRgb(0xA0, 0xA8, 0xB8));

            var root = new Border
            {
                Background      = bgSurface,
                BorderBrush     = border,
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(6, 0, 6, 6),
                Padding         = new Thickness(20, 18, 20, 18),
            };

            var layout = new Grid();
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // title
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // nav bar
            layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // entries
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // filename
            layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // actions

            // Title
            var hdr = new TextBlock
            {
                Text       = title,
                FontSize   = 14,
                FontWeight = FontWeights.SemiBold,
                Foreground = textPri,
                Margin     = new Thickness(0, 0, 0, 12),
            };
            Grid.SetRow(hdr, 0);
            layout.Children.Add(hdr);

            // Nav bar: Back, Up, Path
            var nav = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            nav.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            nav.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            nav.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var btnBack = new Button
            {
                Content = "←",
                Style   = Application.Current?.TryFindResource("BtnGhost") as Style,
                Padding = new Thickness(10, 6, 10, 6),
                Margin  = new Thickness(0, 0, 6, 0),
            };
            btnBack.Click += (_, _) =>
            {
                if (_history.Count > 0) NavigateTo(_history.Pop(), pushHistory: false);
            };
            Grid.SetColumn(btnBack, 0);
            nav.Children.Add(btnBack);

            var btnUp = new Button
            {
                Content = "↑",
                Style   = Application.Current?.TryFindResource("BtnGhost") as Style,
                Padding = new Thickness(10, 6, 10, 6),
                Margin  = new Thickness(0, 0, 8, 0),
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
                IsReadOnly = true,
                FontFamily = new System.Windows.Media.FontFamily("Cascadia Mono, Consolas"),
                FontSize   = 11.5,
                Height     = 34,
                Padding    = new Thickness(10, 0, 10, 0),
            };
            Grid.SetColumn(_pathBox, 2);
            nav.Children.Add(_pathBox);
            Grid.SetRow(nav, 1);
            layout.Children.Add(nav);

            // Directory / File list
            var listBorder = new Border
            {
                Background      = bgCard,
                BorderBrush     = border,
                BorderThickness = new Thickness(1),
                CornerRadius    = new CornerRadius(4),
                Margin          = new Thickness(0, 0, 0, 12),
            };
            _entries = new ListBox
            {
                Background      = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Foreground      = textSec,
                FontSize        = 12.5,
                Padding         = new Thickness(4),
            };
            _entries.MouseDoubleClick += (_, _) => OpenSelectedEntry();
            _entries.SelectionChanged += (_, _) =>
            {
                if (_entries.SelectedItem is FileEntry fe && !fe.IsDir)
                    _nameBox.Text = fe.Name;
            };
            listBorder.Child = _entries;
            Grid.SetRow(listBorder, 2);
            layout.Children.Add(listBorder);

            // Filename row
            var nameRow = new Grid { Margin = new Thickness(0, 0, 0, 14) };
            nameRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            nameRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var nameLbl = new TextBlock
            {
                Text              = "FILE NAME",
                Style             = Application.Current?.TryFindResource("Label") as Style,
                VerticalAlignment = VerticalAlignment.Center,
                Margin            = new Thickness(0, 0, 12, 0),
            };
            Grid.SetColumn(nameLbl, 0);
            nameRow.Children.Add(nameLbl);

            var cleanDefault = defaultFileName.EndsWith(_extension, StringComparison.OrdinalIgnoreCase)
                ? defaultFileName
                : defaultFileName + _extension;
            _nameBox = new TextBox
            {
                Text       = cleanDefault,
                FontFamily = new System.Windows.Media.FontFamily("Cascadia Mono, Consolas"),
                FontSize   = 12.5,
                Height     = 36,
            };
            Grid.SetColumn(_nameBox, 1);
            nameRow.Children.Add(_nameBox);
            Grid.SetRow(nameRow, 3);
            layout.Children.Add(nameRow);

            // Action buttons
            var actions = new StackPanel
            {
                Orientation         = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
            };
            var btnCancel = new Button
            {
                Content = "Cancel",
                Style   = Application.Current?.TryFindResource("BtnGhost") as Style,
                Padding = new Thickness(16, 8, 16, 8),
                Margin  = new Thickness(0, 0, 10, 0),
            };
            btnCancel.Click += (_, _) => { DialogResult = false; Close(); };
            actions.Children.Add(btnCancel);

            var btnSave = new Button
            {
                Content = "Save",
                Style   = Application.Current?.TryFindResource("BtnPrimary") as Style,
                Padding = new Thickness(20, 8, 20, 8),
            };
            btnSave.Click += (_, _) => ConfirmSave();
            actions.Children.Add(btnSave);

            Grid.SetRow(actions, 4);
            layout.Children.Add(actions);

            root.Child = layout;
            Content    = root;

            KeyDown += (_, e) =>
            {
                if (e.Key == Key.Escape) { DialogResult = false; Close(); }
                else if (e.Key == Key.Enter) ConfirmSave();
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
                _entries.Items.Add(new FileEntry(d.Name, d.Name, true));
        }

        private void RefreshEntries()
        {
            _entries.Items.Clear();
            try
            {
                foreach (var d in Directory.GetDirectories(_currentDir).OrderBy(x => x))
                    _entries.Items.Add(new FileEntry($"[DIR]  {Path.GetFileName(d)}", d, true));

                foreach (var f in Directory.GetFiles(_currentDir, $"*{_extension}").OrderBy(x => x))
                    _entries.Items.Add(new FileEntry($"       {Path.GetFileName(f)}", f, false));
            }
            catch { }
        }

        private void OpenSelectedEntry()
        {
            if (_entries.SelectedItem is not FileEntry fe) return;
            if (fe.IsDir) NavigateTo(fe.FullPath);
            else { _nameBox.Text = Path.GetFileName(fe.FullPath); ConfirmSave(); }
        }

        private void ConfirmSave()
        {
            var name = _nameBox.Text.Trim();
            if (string.IsNullOrEmpty(name)) return;
            if (!name.EndsWith(_extension, StringComparison.OrdinalIgnoreCase))
                name += _extension;

            var full = Path.Combine(_currentDir, name);
            if (File.Exists(full))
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

        private sealed record FileEntry(string Display, string FullPath, bool IsDir)
        {
            public string Name => Path.GetFileName(FullPath);
            public override string ToString() => Display;
        }

        public static string? ShowSave(string title, string defaultFileName, string extension)
        {
            var dlg = new VectorSaveDialog(title, defaultFileName, extension);
            return dlg.ShowDialog() == true ? dlg.SelectedPath : null;
        }
    }
}
