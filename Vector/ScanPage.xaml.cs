namespace Vector
{
    public partial class ScanPage : System.Windows.Controls.Page
    {
        private readonly ScanEngine _engine = new();
        private readonly ObservableCollection<ScanFinding> _allFindings = new();
        private readonly DispatcherTimer _elapsedTimer = new() { Interval = TimeSpan.FromSeconds(1) };
        private DateTime _scanStartedUtc;
        private int _completedModules;
        private int _activeModuleCount;
        private string _severityFilter = "All severities";
        private string _searchQuery = string.Empty;
        private ScanFinding? _selectedFinding;
        private GraphLayerFilter _graphLayer = GraphLayerFilter.All;
        private GraphNode? _selectedGraphNode;
        private double _graphScale = 1.0;
        private double _graphPanX = 0;
        private double _graphPanY = 0;
        private System.Windows.Point? _panAnchor;

        public bool HasUnsavedWork { get; private set; }

        public ScanPage(string? preTarget = null)
        {
            InitializeComponent();
            var target = preTarget ?? ScanState.PendingTarget;
            ScanState.PendingTarget = null;
            if (target is not null) TxtTarget.Text = target;

            _engine.FindingAdded  += OnFindingAdded;
            _engine.RiskUpdated   += OnRiskUpdated;
            _engine.ModuleUpdated += OnModuleUpdated;
            _engine.Completed     += OnCompleted;
            _engine.Error         += OnError;
            _engine.Started       += OnScanStarted;
            _engine.InitModules();

            _elapsedTimer.Tick += (_, _) =>
            {
                var elapsed = DateTime.UtcNow - _scanStartedUtc;
                ScanningText.Text = $"Scanning · {elapsed:mm\\:ss}";
            };

            ModuleProgressText.Text  = $"0/{_engine.Modules.Count}";
            ModuleList.ItemsSource   = _engine.Groups;
            FindingsList.ItemsSource = _allFindings;
            EmptyState.Visibility    = Visibility.Visible;

            ThemeService.ThemeChanged += () =>
            {
                Dispatcher.Invoke(() =>
                {
                    FindingsList.Items.Refresh();
                    if (_selectedFinding is not null)
                    {
                        InspSevBadge.Background = _selectedFinding.SeverityBg;
                        InspSevText.Foreground  = _selectedFinding.SeverityColor;
                    }
                    OnRiskUpdated(_engine.RiskScore, RiskScorer.Label(_engine.RiskScore));
                    if (GraphView.Visibility == Visibility.Visible) RenderEntityGraph();
                });
            };
        }

        private void OnToggleOptions(object sender, RoutedEventArgs e)
        {
            OptionsPanel.Visibility = OptionsPanel.Visibility == Visibility.Visible
                ? Visibility.Collapsed : Visibility.Visible;
        }

        public void ToggleEntityGraphView()
        {
            if (GraphView.Visibility == Visibility.Visible) ShowFindingsMode();
            else ShowGraphMode();
        }

        private void OnShowFindingsMode(object sender, RoutedEventArgs e) => ShowFindingsMode();
        private void OnShowGraphMode(object sender, RoutedEventArgs e) => ShowGraphMode();

        private void ShowFindingsMode()
        {
            FindingsView.Visibility = Visibility.Visible;
            GraphView.Visibility    = Visibility.Collapsed;
            BtnModeFindings.Style   = Application.Current?.TryFindResource("BtnPrimary") as Style;
            BtnModeGraph.Style      = Application.Current?.TryFindResource("BtnGhost") as Style;
        }

        private void ShowGraphMode()
        {
            FindingsView.Visibility = Visibility.Collapsed;
            GraphView.Visibility    = Visibility.Visible;
            BtnModeFindings.Style   = Application.Current?.TryFindResource("BtnGhost") as Style;
            BtnModeGraph.Style      = Application.Current?.TryFindResource("BtnPrimary") as Style;
            RenderEntityGraph();
        }

        private void OnCategoryHeaderClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (sender is FrameworkElement fe && fe.DataContext is ModuleGroup grp)
                grp.IsExpanded = !grp.IsExpanded;
        }

        private void OnClearScan(object sender, RoutedEventArgs e)
        {
            if (_engine.IsRunning)
            {
                ToastService.Show("Cancel the running scan before clearing.", ToastKind.Warn);
                return;
            }
            _engine.Findings.Clear();
            _allFindings.Clear();
            _selectedFinding = null;
            HasUnsavedWork   = false;
            InspectorBody.Visibility  = Visibility.Collapsed;
            InspectorEmpty.Visibility = Visibility.Visible;
            ChainsBadge.Visibility    = Visibility.Collapsed;
            EmptyState.Visibility     = Visibility.Visible;
            FindingsCount.Text        = "Findings";
            RiskScore.Text            = "—";
            RiskLabel.Text            = "Not scanned";
            RiskScore.Foreground      = Application.Current?.TryFindResource("TextPrimary") as System.Windows.Media.Brush
                                        ?? Brushes.White;
            ScanProgress.Value        = 0;
            ResetSeverityCounts();
            foreach (var m in _engine.Modules)
            {
                m.ElapsedMs    = 0;
                m.FindingCount = 0;
                m.Status       = m.IsEnabled ? "Queued" : "Skipped";
            }
            var enabled = _engine.Modules.Count(m => m.IsEnabled);
            ModuleProgressText.Text = $"0/{enabled}";
            ToastService.Show("Scan cleared. Ready for next target.", ToastKind.Info);
        }

        public void DisposeEngine()
        {
            _elapsedTimer.Stop();
            _engine.Dispose();
        }

        public void FocusTarget() => TxtTarget.Focus();

        public void LoadTarget(string target)
        {
            TxtTarget.Text = target;
            TxtTarget.Focus();
        }

        public void LoadWorkspace(Workspace ws)
        {
            TxtTarget.Text        = ws.Target;
            TxtWorkspaceName.Text = ws.Name;
            _engine.Findings.Clear();
            _allFindings.Clear();
            foreach (var f in ws.Findings)
                _engine.Findings.Add(f);
            RefreshFilteredList();
            UpdateSeverityCounts();
            FindingsCount.Text    = $"Findings  ({_engine.Findings.Count})";
            EmptyState.Visibility = _engine.Findings.Any() ? Visibility.Collapsed : Visibility.Visible;
            OnRiskUpdated(ws.RiskScore, RiskScorer.Label(ws.RiskScore));
            var chains = ExposureCorrelator.Analyze(_engine.Findings);
            ChainsBadgeText.Text   = chains.Count == 1 ? "1 chain" : $"{chains.Count} chains";
            ChainsBadge.Visibility = chains.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            HasUnsavedWork = false;
        }

        public bool OpenEncryptedCase(string? preselectedPath = null)
        {
            var path = preselectedPath ?? VectorSaveDialog.ShowOpen(
                "Open Encrypted Case (.veccase)",
                ".veccase");
            if (path is null) return false;

            while (true)
            {
                var pwd = VectorDialog.ShowPasswordPrompt(
                    $"Enter the password to decrypt \"{System.IO.Path.GetFileName(path)}\":",
                    "Decrypt Case",
                    "Decrypt & Open");
                if (string.IsNullOrEmpty(pwd)) return false;

                try
                {
                    var ws = VectorCaseFormat.LoadEncrypted(path, pwd);
                    LoadWorkspace(ws);
                    ToastService.Show($"Opened encrypted case: {ws.Name} ({ws.Findings.Count} findings)", ToastKind.Success);
                    return true;
                }
                catch (System.Security.Cryptography.CryptographicException)
                {
                    ToastService.Show("Incorrect password or tampered .veccase file.", ToastKind.Error);
                }
                catch (Exception ex)
                {
                    ToastService.Show($"Could not open .veccase: {ex.Message}", ToastKind.Error);
                    return false;
                }
            }
        }

        private void OnSelectAllModules(object sender, RoutedEventArgs e)
        {
            if (_engine.IsRunning) return;
            foreach (var m in _engine.Modules) m.IsEnabled = true;
            ModuleProgressText.Text = $"0/{_engine.Modules.Count}";
        }

        private void OnSelectNoModules(object sender, RoutedEventArgs e)
        {
            if (_engine.IsRunning) return;
            foreach (var m in _engine.Modules) m.IsEnabled = false;
            ModuleProgressText.Text = "0/0";
        }

        private void OnProfileChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
        {
            if (!_engine.Modules.Any() || _engine.IsRunning) return;
            var profile = (CmbProfile.SelectedItem as ComboBoxItem)?.Tag?.ToString()
                       ?? (CmbProfile.SelectedItem as ComboBoxItem)?.Content?.ToString()
                       ?? "all";
            _engine.ApplyProfile(profile);
            var enabled = _engine.Modules.Count(m => m.IsEnabled);
            ModuleProgressText.Text = $"0/{enabled}";
        }

        // ── Scan lifecycle ────────────────────────────────────────────────────

        public static string NormalizeTarget(string raw)
        {
            var s = raw.Trim().ToLowerInvariant();
            if (s.StartsWith("https://", StringComparison.Ordinal)) s = s[8..];
            else if (s.StartsWith("http://", StringComparison.Ordinal)) s = s[7..];
            s = s.TrimStart('/');
            // If a full URL path/query was pasted (not a CIDR like 10.0.0.0/24), keep only host(:port)
            int slash = s.IndexOf('/');
            if (slash > 0 && !int.TryParse(s[(slash + 1)..], out _))
                s = s[..slash];
            return s.TrimEnd('/');
        }

        public static List<string> ParseBatchTargets(string raw)
        {
            return raw.Split(new[] { ',', ';', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries)
                      .Select(NormalizeTarget)
                      .Where(t => !string.IsNullOrEmpty(t) && PythonBridge.IsValidTarget(t))
                      .Distinct(StringComparer.OrdinalIgnoreCase)
                      .ToList();
        }

        private async void OnStartScan(object sender, RoutedEventArgs e)
        {
            var targets = ParseBatchTargets(TxtTarget.Text);
            if (targets.Count == 0)
            {
                ToastService.Show("Enter a valid target domain, IP, or comma-separated batch.", ToastKind.Warn);
                return;
            }

            if (targets.Count == 1)
                TxtTarget.Text = targets[0];

            var consentLabel = targets.Count == 1 ? targets[0] : $"{targets.Count} targets ({targets[0]}...)";
            if (targets.Any(t => !AuthConsentDialog.IsRemembered(t)))
            {
                var consent = new AuthConsentDialog(consentLabel) { Owner = Window.GetWindow(this) };
                if (consent.ShowDialog() != true) return;
            }

            _allFindings.Clear();
            _selectedFinding = null;
            HasUnsavedWork   = false;
            InspectorBody.Visibility  = Visibility.Collapsed;
            InspectorEmpty.Visibility = Visibility.Visible;
            BtnScan.IsEnabled      = false;
            BtnCancel.Visibility   = Visibility.Visible;
            ScanningBadge.Visibility = Visibility.Visible;
            EmptyState.Visibility  = Visibility.Collapsed;
            ResetSeverityCounts();

            var timeoutSec = CmbTimeout.SelectedIndex switch { 1 => 45, 2 => 90, 3 => 180, 4 => 300, _ => 25 };
            var workers = CmbWorkers.SelectedIndex switch { 1 => 32, 2 => 64, 3 => 6, _ => 16 };
            var ua = CmbUserAgent.SelectedIndex switch
            {
                1 => "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                2 => "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                _ => $"Vector-OSINT/{Brand.Version}",
            };
            var opts = new ScanOptions
            {
                Depth           = CmbDepth.SelectedIndex + 1,
                TimeoutSeconds  = timeoutSec,
                Workers         = workers,
                UserAgent       = ua,
                VerifyTls       = ChkVerifyTls.IsChecked != false,
                FollowRedirects = ChkFollowRedirects.IsChecked != false,
                Jitter          = CmbWorkers.SelectedIndex == 3,
                CustomHeader    = TxtCustomHeader.Text.Trim(),
                WatchPattern    = TxtWatchPattern.Text.Trim(),
            };
            if (ChkAfkMode.IsChecked == true)
                SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
            foreach (var t in targets)
            {
                if (targets.Count > 1)
                    ToastService.Show($"Scanning batch target: {t}", ToastKind.Info);
                await _engine.StartAsync(t, opts);
            }
        }

        private void OnScanStarted()
        {
            _completedModules  = 0;
            _activeModuleCount = Math.Max(1, _engine.Modules.Count(m => m.IsEnabled));
            _scanStartedUtc    = DateTime.UtcNow;
            ScanProgress.Maximum = _activeModuleCount;
            ScanProgress.Value   = 0;
            ModuleProgressText.Text = $"0/{_activeModuleCount}";
            ScanningText.Text       = "Scanning · 00:00";
            _elapsedTimer.Start();
        }

        private void OnModuleUpdated(ScanModule mod)
        {
            if (mod.Status is "Done" or "Error")
            {
                _completedModules = _engine.Modules.Count(m => m.IsEnabled && m.Status is "Done" or "Error");
                if (AppSettings.ReduceMotion)
                {
                    ScanProgress.Value = _completedModules;
                }
                else
                {
                    var anim = new System.Windows.Media.Animation.DoubleAnimation(
                        _completedModules, TimeSpan.FromMilliseconds(160))
                    {
                        EasingFunction = new System.Windows.Media.Animation.CubicEase
                        {
                            EasingMode = System.Windows.Media.Animation.EasingMode.EaseOut
                        }
                    };
                    ScanProgress.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, anim);
                }
                ModuleProgressText.Text = $"{_completedModules}/{_activeModuleCount}";
            }
        }

        private void OnCancel(object sender, RoutedEventArgs e)
        {
            _engine.Cancel();
            FinishScanUI();
            ToastService.Show("Scan cancelled.", ToastKind.Warn);
        }

        // ── Finding handling ──────────────────────────────────────────────────

        private void OnFindingAdded(ScanFinding f)
        {
            HasUnsavedWork = true;
            if (MatchesFilter(f)) _allFindings.Add(f);
            UpdateSeverityCounts();
            FindingsCount.Text = $"Findings  ({_engine.Findings.Count})";
            EmptyState.Visibility = Visibility.Collapsed;
        }

        private bool MatchesFilter(ScanFinding f)
        {
            if (_severityFilter != "All severities" &&
                !f.Severity.ToString().Equals(_severityFilter, StringComparison.OrdinalIgnoreCase))
                return false;

            if (!string.IsNullOrEmpty(_searchQuery))
            {
                return f.Title.Contains(_searchQuery, StringComparison.OrdinalIgnoreCase)
                    || f.Detail.Contains(_searchQuery, StringComparison.OrdinalIgnoreCase)
                    || f.Module.Contains(_searchQuery, StringComparison.OrdinalIgnoreCase);
            }
            return true;
        }

        private void OnSearchChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
        {
            _searchQuery = TxtSearch.Text.Trim();
            RefreshFilteredList();
        }

        private void OnFilterChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
        {
            _severityFilter = (SeverityFilter.SelectedItem as ComboBoxItem)?.Content?.ToString()
                              ?? "All severities";
            RefreshFilteredList();
        }

        private void RefreshFilteredList()
        {
            _allFindings.Clear();
            foreach (var f in _engine.Findings)
                if (MatchesFilter(f)) _allFindings.Add(f);
        }

        // ── Risk / completion ─────────────────────────────────────────────────

        private void OnRiskUpdated(int score, string label)
        {
            RiskScore.Text       = score.ToString();
            RiskLabel.Text       = label;
            RiskScore.Foreground = RiskScorer.Color(score);
        }

        private void OnCompleted()
        {
            FinishScanUI();
            var chains = ExposureCorrelator.Analyze(_engine.Findings);
            if (chains.Count > 0)
            {
                ChainsBadgeText.Text   = $"{chains.Count} chain{(chains.Count == 1 ? "" : "s")}";
                ChainsBadge.Visibility = Visibility.Visible;
            }
            else
            {
                ChainsBadge.Visibility = Visibility.Collapsed;
            }

            ToastService.Show(
                $"Scan complete — {_engine.Findings.Count} findings  |  Risk: {_engine.RiskLabel}",
                ToastKind.Success);

            if (AppSettings.AutoSaveWorkspace) SaveWorkspace();
            if (ChkAfkMode.IsChecked == true && _engine.Findings.Any())
                SaveAfkSnapshot();
            if (GraphView.Visibility == Visibility.Visible) RenderEntityGraph();
        }

        private void OnToggleWatch(object sender, RoutedEventArgs e)
        {
            var targets = ParseBatchTargets(TxtTarget.Text);
            var target = targets.FirstOrDefault() ?? _engine.Target;
            if (string.IsNullOrWhiteSpace(target) || !PythonBridge.IsValidTarget(target))
            {
                ToastService.Show("Enter a valid target domain or IP before scheduling Watch.", ToastKind.Warn);
                return;
            }
            if (!AuthConsentDialog.IsRemembered(target))
            {
                var consent = new AuthConsentDialog(target) { Owner = Window.GetWindow(this) };
                if (consent.ShowDialog() != true) return;
            }
            var existing = ScanDatabase.GetMonitors().FirstOrDefault(m => m.Target.Equals(target, StringComparison.OrdinalIgnoreCase));
            var choice = VectorDialog.ShowWatchIntervalPicker(target, existing);
            if (choice < 0) return;
            if (choice == 0 && existing is not null)
            {
                ScanDatabase.DeleteMonitor(existing.Id);
                WatchBtnText.Text = "Watch";
                ToastService.Show($"Stopped Drift Watch for {target}.", ToastKind.Info);
                return;
            }
            var profile = (CmbProfile.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "passive";
            if (profile == "all") profile = "passive";
            ScanDatabase.UpsertMonitor(target, profile, CmbDepth.SelectedIndex + 1, choice);
            WatchBtnText.Text = $"Watching ({choice}h)";
            ToastService.Show($"Scheduled Drift Watch for {target} every {choice}h.", ToastKind.Success);
        }

        private void SaveAfkSnapshot()
        {
            try
            {
                var afkDir = System.IO.Path.Combine(AppSettings.DataDir, "afk_exports");
                Directory.CreateDirectory(afkDir);
                var safeTarget = string.Concat(_engine.Target.Select(c => System.IO.Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
                var stamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
                ReportExporter.ExportJson(_engine.Target, _engine.Findings, _engine.RiskScore, System.IO.Path.Combine(afkDir, $"vector_{safeTarget}_{stamp}.json"));
                ReportExporter.ExportText(_engine.Target, _engine.Findings, _engine.RiskScore, System.IO.Path.Combine(afkDir, $"vector_{safeTarget}_{stamp}.txt"));
                HasUnsavedWork = false;
                ToastService.Show("AFK snapshot saved to afk_exports.", ToastKind.Info);
            }
            catch (Exception ex)
            {
                ErrorSystem.Log($"AFK snapshot failed: {ex.Message}");
            }
        }

        private void OnShowDrift(object sender, RoutedEventArgs e)
        {
            if (!_engine.Findings.Any())
            {
                ToastService.Show("Run a scan first to compare drift.", ToastKind.Warn);
                return;
            }
            var (prevRisk, prevFindings) = ScanDatabase.GetPreviousScan(_engine.Target, _engine.CurrentScanId);
            if (prevFindings.Count == 0)
            {
                VectorDialog.ShowOk(
                    $"No prior scan found in local SQLite for {_engine.Target}.\nRun a second scan later to track newly opened or resolved exposures.",
                    "Attack-Surface Drift", DialogTone.Info);
                return;
            }
            var diff = ScanDiff.Compare(prevFindings, prevRisk, _engine.Findings, _engine.RiskScore);
            var deltaStr = diff.RiskDelta >= 0 ? $"+{diff.RiskDelta}" : diff.RiskDelta.ToString();
            var topNew = string.Join("\n", diff.Items
                .Where(i => i.Kind == DriftKind.New)
                .Take(5)
                .Select(i => $"+ [{i.Finding.SeverityShort}] {i.Finding.Title}"));

            var msg = $"Target: {_engine.Target}\n" +
                      $"New: {diff.NewCount}   Resolved: {diff.ResolvedCount}   Persistent: {diff.PersistentCount}\n" +
                      $"Risk Delta: {deltaStr} (Previous: {prevRisk} -> Current: {_engine.RiskScore})" +
                      (string.IsNullOrEmpty(topNew) ? "" : $"\n\nTop New Exposures:\n{topNew}");

            VectorDialog.ShowOk(msg, "Attack-Surface Drift", diff.NewCount > 0 ? DialogTone.Warn : DialogTone.Info);
        }

        private void OnShowChains(object sender, RoutedEventArgs e)
        {
            if (!_engine.Findings.Any())
            {
                ToastService.Show("Run a scan first to correlate exposure chains.", ToastKind.Warn);
                return;
            }
            var chains = ExposureCorrelator.Analyze(_engine.Findings);
            if (chains.Count == 0)
            {
                VectorDialog.ShowOk(
                    "No compounding multi-signal exposure chains detected for this scan.",
                    "Exposure Correlator", DialogTone.Info);
                return;
            }
            var sb = new StringBuilder();
            foreach (var c in chains)
            {
                sb.AppendLine($"[{c.Severity.ToString().ToUpper()}] {c.Name}");
                sb.AppendLine($"Signals: {c.Evidence}");
                sb.AppendLine($"Fix first: {c.PriorityFix}");
                sb.AppendLine();
            }
            VectorDialog.ShowOk(sb.ToString().TrimEnd(), $"Exposure Chains ({chains.Count})", DialogTone.Warn);
        }

        private void OnError(string msg)
        {
            FinishScanUI();
            ToastService.Show($"Engine error: {msg}", ToastKind.Error);
            ErrorSystem.Log($"ScanPage engine error: {msg}");
        }

        private void OnSeverityPillClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (sender is not Border b || b.Tag is not string sev) return;
            if (_severityFilter.Equals(sev, StringComparison.OrdinalIgnoreCase))
                SeverityFilter.SelectedIndex = 0;
            else
            {
                for (int i = 0; i < SeverityFilter.Items.Count; i++)
                {
                    if ((SeverityFilter.Items[i] as ComboBoxItem)?.Content?.ToString() == sev)
                    { SeverityFilter.SelectedIndex = i; break; }
                }
            }
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Auto, SetLastError = true)]
        private static extern uint SetThreadExecutionState(uint esFlags);
        private const uint ES_CONTINUOUS = 0x80000000;
        private const uint ES_SYSTEM_REQUIRED = 0x00000001;

        private void FinishScanUI()
        {
            try { SetThreadExecutionState(ES_CONTINUOUS); } catch { }
            _elapsedTimer.Stop();
            ScanningBadge.Visibility = Visibility.Collapsed;
            BtnCancel.Visibility     = Visibility.Collapsed;
            BtnScan.IsEnabled        = true;
        }

        // ── Severity counts ───────────────────────────────────────────────────

        private void UpdateSeverityCounts()
        {
            var all = _engine.Findings;
            CountCritical.Text = all.Count(f => f.Severity == Severity.Critical).ToString();
            CountHigh.Text     = all.Count(f => f.Severity == Severity.High).ToString();
            CountMedium.Text   = all.Count(f => f.Severity == Severity.Medium).ToString();
            CountLow.Text      = all.Count(f => f.Severity == Severity.Low).ToString();
        }

        private void ResetSeverityCounts()
        {
            CountCritical.Text = "0";
            CountHigh.Text     = "0";
            CountMedium.Text   = "0";
            CountLow.Text      = "0";
            FindingsCount.Text = "Findings";
        }

        // ── Workspace save ────────────────────────────────────────────────────

        private void SaveWorkspace()
        {
            var name = TxtWorkspaceName.Text.Trim();
            if (string.IsNullOrEmpty(name))
                name = $"{_engine.Target}_{DateTime.Now:yyyyMMdd_HHmm}";

            WorkspaceManager.Save(new Workspace
            {
                Name      = name,
                Target    = _engine.Target,
                RiskScore = _engine.RiskScore,
                Findings  = _engine.Findings.ToList(),
            });
        }

        // ── Finding selection & Graph canvas ──────────────────────────────────

        private void OnFindingRowActivate(object sender, RoutedEventArgs e)
        {
            if (sender is FrameworkElement fe && fe.DataContext is ScanFinding f)
                SelectFinding(f);
        }

        private void SelectFinding(ScanFinding f)
        {
            _selectedFinding         = f;
            InspSevBadge.Background  = f.SeverityBg;
            InspSevText.Text         = f.SeverityShort;
            InspSevText.Foreground   = f.SeverityColor;
            InspModule.Text          = f.Module;
            InspTime.Text            = f.Time.ToString("HH:mm:ss");
            InspTitle.Text           = f.Title;
            InspDetail.Text          = f.Detail;
            InspEvidence.Text        = string.IsNullOrWhiteSpace(f.Evidence) ? f.Detail : f.Evidence;
            _suppressTriageEvents    = true;
            InspNote.Text            = f.Note;
            CmbTriageStatus.SelectedIndex = f.Status switch
            {
                "verified"       => 1,
                "false_positive" => 2,
                "fixed"          => 3,
                _                => 0,
            };
            _suppressTriageEvents    = false;

            if (!string.IsNullOrWhiteSpace(f.Fix))
            {
                InspFix.Text           = f.Fix;
                InspFixCard.Visibility = Visibility.Visible;
            }
            else
            {
                InspFixCard.Visibility = Visibility.Collapsed;
            }

            InspectorEmpty.Visibility = Visibility.Collapsed;
            InspectorBody.Visibility  = Visibility.Visible;
        }

        private void OnGraphLayerClick(object sender, RoutedEventArgs e)
        {
            if (sender is not FrameworkElement fe || fe.Tag is not string tag) return;
            _graphLayer = tag switch
            {
                "infra"  => GraphLayerFilter.Infrastructure,
                "web"    => GraphLayerFilter.WebAndAuth,
                "chains" => GraphLayerFilter.CriticalChains,
                _        => GraphLayerFilter.All,
            };
            RenderEntityGraph();
        }

        private void OnResetGraphView(object sender, RoutedEventArgs e)
        {
            _graphScale = 1.0;
            _graphPanX  = 0;
            _graphPanY  = 0;
            ApplyGraphTransform();
        }

        private void ApplyGraphTransform()
        {
            var tg = new System.Windows.Media.TransformGroup();
            tg.Children.Add(new System.Windows.Media.ScaleTransform(_graphScale, _graphScale));
            tg.Children.Add(new System.Windows.Media.TranslateTransform(_graphPanX, _graphPanY));
            GraphCanvas.RenderTransform = tg;
        }

        private void OnGraphWheel(object sender, System.Windows.Input.MouseWheelEventArgs e)
        {
            _graphScale = Math.Clamp(_graphScale + (e.Delta > 0 ? 0.1 : -0.1), 0.5, 2.0);
            ApplyGraphTransform();
        }

        private void OnGraphPanStart(object sender, System.Windows.Input.MouseButtonEventArgs e)
            => _panAnchor = e.GetPosition(GraphView);

        private void OnGraphPanMove(object sender, System.Windows.Input.MouseEventArgs e)
        {
            if (_panAnchor is null || e.LeftButton != System.Windows.Input.MouseButtonState.Pressed) return;
            var cur = e.GetPosition(GraphView);
            _graphPanX += cur.X - _panAnchor.Value.X;
            _graphPanY += cur.Y - _panAnchor.Value.Y;
            _panAnchor  = cur;
            ApplyGraphTransform();
        }

        private void OnGraphPanEnd(object sender, System.Windows.Input.MouseButtonEventArgs e)
            => _panAnchor = null;

        private void OnGraphPivotScan(object sender, RoutedEventArgs e)
        {
            if (_selectedGraphNode is null || _selectedGraphNode.Kind is not (GraphNodeKind.Host or GraphNodeKind.Ip)) return;
            if (_engine.IsRunning) { ToastService.Show("Cancel current scan before pivoting.", ToastKind.Warn); return; }
            TxtTarget.Text = _selectedGraphNode.Label;
            ShowFindingsMode();
            OnStartScan(sender, e);
        }

        private void OnGraphAddToBatch(object sender, RoutedEventArgs e)
        {
            if (_selectedGraphNode is null || _selectedGraphNode.Kind is not (GraphNodeKind.Host or GraphNodeKind.Ip)) return;
            AppendBatchTarget(_selectedGraphNode.Label);
        }

        private void AppendBatchTarget(string targetValue)
        {
            var current = ParseBatchTargets(TxtTarget.Text);
            if (!current.Contains(targetValue, StringComparer.OrdinalIgnoreCase))
                current.Add(targetValue);
            TxtTarget.Text = string.Join(", ", current);
            ToastService.Show($"Added {targetValue} to batch.", ToastKind.Info);
        }

        private void RenderEntityGraph()
        {
            GraphCanvas.Children.Clear();
            var tgt    = string.IsNullOrWhiteSpace(_engine.Target) ? TxtTarget.Text.Trim() : _engine.Target;
            var iocs   = IocExtractor.Extract(_engine.Findings);
            var chains = ExposureCorrelator.Analyze(_engine.Findings);
            var graph  = EntityGraphBuilder.Build(tgt, _engine.Findings, iocs, chains, _graphLayer);

            GraphStatsText.Text = $"{graph.Nodes.Count} nodes · {graph.Edges.Count} edges";

            var bgCard   = Application.Current?.TryFindResource("BgCard") as System.Windows.Media.Brush ?? Brushes.Black;
            var borderBr = Application.Current?.TryFindResource("Border") as System.Windows.Media.Brush ?? Brushes.Gray;
            var sigBr    = Application.Current?.TryFindResource("Signal") as System.Windows.Media.Brush ?? Brushes.DodgerBlue;
            var edgeBr   = Application.Current?.TryFindResource("BorderStrong") as System.Windows.Media.Brush ?? Brushes.Gray;
            var textPri  = Application.Current?.TryFindResource("TextPrimary") as System.Windows.Media.Brush ?? Brushes.White;
            var textMut  = Application.Current?.TryFindResource("TextMuted") as System.Windows.Media.Brush ?? Brushes.Gray;

            var colTitles = new[] { "TARGET", "HOSTS", "NETWORK", "SURFACES", "RISKS & CHAINS" };
            const double colWidth = 212;
            const double nodeW    = 176;
            const double nodeH    = 48;

            for (int c = 0; c < colTitles.Length; c++)
            {
                var hdr = new TextBlock
                {
                    Text       = colTitles[c],
                    Style      = Application.Current?.TryFindResource("Label") as Style,
                    Foreground = textMut,
                };
                System.Windows.Controls.Canvas.SetLeft(hdr, 20 + c * colWidth);
                System.Windows.Controls.Canvas.SetTop(hdr, 12);
                GraphCanvas.Children.Add(hdr);
            }

            var pos = new Dictionary<string, System.Windows.Rect>(StringComparer.OrdinalIgnoreCase);
            double maxH = 520;
            for (int c = 0; c < 5; c++)
            {
                var colNodes = graph.Nodes.Where(n => n.Column == c).ToList();
                for (int i = 0; i < colNodes.Count; i++)
                {
                    double x = 20 + c * colWidth;
                    double y = 42 + i * 64;
                    pos[colNodes[i].Id] = new System.Windows.Rect(x, y, nodeW, nodeH);
                    if (y + nodeH + 40 > maxH) maxH = y + nodeH + 40;
                }
            }
            GraphCanvas.Height = maxH;
            GraphCanvas.Width  = 20 + 5 * colWidth;

            var selId = _selectedGraphNode?.Id;
            var connectedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(selId))
            {
                connectedIds.Add(selId);
                foreach (var edge in graph.Edges)
                {
                    if (edge.FromId.Equals(selId, StringComparison.OrdinalIgnoreCase)) connectedIds.Add(edge.ToId);
                    if (edge.ToId.Equals(selId, StringComparison.OrdinalIgnoreCase)) connectedIds.Add(edge.FromId);
                }
            }

            foreach (var edge in graph.Edges)
            {
                if (!pos.TryGetValue(edge.FromId, out var r1) || !pos.TryGetValue(edge.ToId, out var r2)) continue;
                bool hi = !string.IsNullOrEmpty(selId) &&
                          (edge.FromId.Equals(selId, StringComparison.OrdinalIgnoreCase) ||
                           edge.ToId.Equals(selId, StringComparison.OrdinalIgnoreCase));
                var p1 = new System.Windows.Point(r1.Right, r1.Top + r1.Height / 2);
                var p2 = new System.Windows.Point(r2.Left,  r2.Top + r2.Height / 2);
                double dx = Math.Max(30, (p2.X - p1.X) / 2);

                var fig = new System.Windows.Media.PathFigure { StartPoint = p1 };
                fig.Segments.Add(new System.Windows.Media.BezierSegment(
                    new System.Windows.Point(p1.X + dx, p1.Y),
                    new System.Windows.Point(p2.X - dx, p2.Y),
                    p2,
                    true));
                var geo = new System.Windows.Media.PathGeometry(new[] { fig });
                var path = new System.Windows.Shapes.Path
                {
                    Data            = geo,
                    Stroke          = hi ? sigBr : edgeBr,
                    StrokeThickness = hi ? 1.8 : 1.0,
                    Opacity         = string.IsNullOrEmpty(selId) ? 0.75 : (hi ? 1.0 : 0.22),
                };
                GraphCanvas.Children.Add(path);
            }

            foreach (var node in graph.Nodes)
            {
                if (!pos.TryGetValue(node.Id, out var rect)) continue;
                bool isSel = node.Id.Equals(selId, StringComparison.OrdinalIgnoreCase);
                bool dim   = !string.IsNullOrEmpty(selId) && !connectedIds.Contains(node.Id);

                var sevColor = node.Severity switch
                {
                    Severity.Critical => Application.Current?.TryFindResource("Danger") as System.Windows.Media.Brush ?? Brushes.Red,
                    Severity.High     => Application.Current?.TryFindResource("Warn") as System.Windows.Media.Brush ?? Brushes.Orange,
                    Severity.Medium   => sigBr,
                    _                 => textMut,
                };

                var cardContent = new Grid();
                cardContent.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(3) });
                cardContent.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                var pip = new Border { Background = sevColor, Margin = new Thickness(0, 0, 8, 0) };
                Grid.SetColumn(pip, 0);
                cardContent.Children.Add(pip);

                var lbls = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
                lbls.Children.Add(new TextBlock
                {
                    Text         = node.Label,
                    FontSize     = 11.5,
                    FontWeight   = FontWeights.SemiBold,
                    Foreground   = textPri,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                });
                lbls.Children.Add(new TextBlock
                {
                    Text         = node.SubLabel,
                    FontSize     = 9.5,
                    FontFamily   = new System.Windows.Media.FontFamily("Cascadia Mono, Consolas"),
                    Foreground   = textMut,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                });
                Grid.SetColumn(lbls, 1);
                cardContent.Children.Add(lbls);

                var btn = new Button
                {
                    Width                      = rect.Width,
                    Height                     = rect.Height,
                    Background                 = bgCard,
                    BorderBrush                = isSel ? sigBr : borderBr,
                    BorderThickness            = new Thickness(isSel ? 1.5 : 1),
                    Padding                    = new Thickness(6, 4, 8, 4),
                    HorizontalContentAlignment = HorizontalAlignment.Stretch,
                    VerticalContentAlignment   = VerticalAlignment.Stretch,
                    Opacity                    = dim ? 0.38 : 1.0,
                    Cursor                     = System.Windows.Input.Cursors.Hand,
                    Content                    = cardContent,
                    Tag                        = node,
                };
                btn.Click += (_, _) => SelectGraphNode(node);
                System.Windows.Controls.Canvas.SetLeft(btn, rect.X);
                System.Windows.Controls.Canvas.SetTop(btn, rect.Y);
                GraphCanvas.Children.Add(btn);
            }
        }

        private void SelectGraphNode(GraphNode node)
        {
            _selectedGraphNode         = node;
            GraphNodeTitle.Text        = node.Label;
            GraphNodeMeta.Text         = $"{node.Kind} · {node.SubLabel} · {node.LinkedFindings.Count} finding(s)";
            GraphPivotActions.Visibility = node.Kind is GraphNodeKind.Host or GraphNodeKind.Ip
                ? Visibility.Visible : Visibility.Collapsed;
            GraphNodeFindings.ItemsSource = node.LinkedFindings;
            if (node.LinkedFindings.Count > 0) SelectFinding(node.LinkedFindings[0]);
            RenderEntityGraph();
        }

        private bool _suppressTriageEvents;

        private void OnTriageStatusChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
        {
            if (_suppressTriageEvents || _selectedFinding is null) return;
            if (CmbTriageStatus.SelectedItem is ComboBoxItem ci && ci.Tag is string tag)
            {
                _selectedFinding.Status = tag;
                HasUnsavedWork = true;
                var activeFindings = _engine.Findings.Where(x => x.Status != "false_positive").ToList();
                var adjusted = RiskScorer.Calculate(activeFindings);
                OnRiskUpdated(adjusted, RiskScorer.Label(adjusted));
            }
        }

        private void OnInspectorNoteChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
        {
            if (_suppressTriageEvents || _selectedFinding is null) return;
            _selectedFinding.Note = InspNote.Text;
            HasUnsavedWork = true;
        }

        private void OnCopyEvidence(object sender, RoutedEventArgs e)
        {
            if (_selectedFinding is null) return;
            var ev = string.IsNullOrWhiteSpace(_selectedFinding.Evidence)
                ? _selectedFinding.Detail
                : _selectedFinding.Evidence;
            System.Windows.Clipboard.SetText(ev);
            ToastService.Show("Copied evidence to clipboard.", ToastKind.Info);
        }

        private void OnShowIocs(object sender, RoutedEventArgs e)
        {
            if (!_engine.Findings.Any())
            { ToastService.Show("Run a scan or open a .veccase first.", ToastKind.Warn); return; }

            var summary = IocExtractor.Extract(_engine.Findings);
            var decision = IocPivotDialog.Show(summary, Window.GetWindow(this));
            if (decision.Action == IocPivotAction.PivotScan && !string.IsNullOrWhiteSpace(decision.TargetValue))
            {
                if (_engine.IsRunning) { ToastService.Show("Cancel active scan before pivoting.", ToastKind.Warn); return; }
                TxtTarget.Text = decision.TargetValue;
                OnStartScan(sender, e);
            }
            else if (decision.Action == IocPivotAction.AddToBatch && !string.IsNullOrWhiteSpace(decision.TargetValue))
            {
                AppendBatchTarget(decision.TargetValue);
            }
        }

        private void OnCopySelectedFinding(object sender, RoutedEventArgs e)
        {
            if (_selectedFinding is null) return;
            var f = _selectedFinding;
            var text = $"[{f.Severity}] {f.Title} ({f.Module}) [{f.Status}]\n\n{f.Detail}"
                     + (string.IsNullOrWhiteSpace(f.Fix) ? "" : $"\n\nFix: {f.Fix}")
                     + (string.IsNullOrWhiteSpace(f.Note) ? "" : $"\n\nNote: {f.Note}");
            System.Windows.Clipboard.SetText(text);
            ToastService.Show("Copied finding to clipboard.", ToastKind.Info);
        }

        // ── Exports ───────────────────────────────────────────────────────────

        public bool SaveEncryptedCase()
        {
            if (!_engine.Findings.Any())
            { ToastService.Show("No findings to save.", ToastKind.Warn); return false; }

            var path = VectorSaveDialog.ShowSave(
                "Save Encrypted Case (.veccase)",
                $"vector_{_engine.Target}_{DateTime.Now:yyyyMMdd}",
                ".veccase");
            if (path is null) return false;

            var pwd = VectorDialog.ShowPasswordPrompt(
                "Enter a password to encrypt this .veccase file (AES-256-GCM):",
                "Encrypt Case");
            if (string.IsNullOrEmpty(pwd)) return false;

            try
            {
                VectorCaseFormat.SaveEncrypted(new Workspace
                {
                    Name      = string.IsNullOrWhiteSpace(TxtWorkspaceName.Text) ? _engine.Target : TxtWorkspaceName.Text.Trim(),
                    Target    = _engine.Target,
                    RiskScore = _engine.RiskScore,
                    Findings  = _engine.Findings.ToList(),
                }, pwd, path);
                HasUnsavedWork = false;
                ToastService.Show("Encrypted .veccase saved.", ToastKind.Success);
                return true;
            }
            catch (Exception ex)
            {
                ToastService.Show($"Encryption failed: {ex.Message}", ToastKind.Error);
                return false;
            }
        }

        public bool ExportDefaultText()
        {
            if (!_engine.Findings.Any()) return false;
            var path = VectorSaveDialog.ShowSave(
                "Export Text Report",
                $"vector_{_engine.Target}_{DateTime.Now:yyyyMMdd}",
                ".txt");
            if (path is null) return false;
            ReportExporter.ExportText(_engine.Target, _engine.Findings, _engine.RiskScore, path);
            HasUnsavedWork = false;
            ToastService.Show("Text report exported.", ToastKind.Success);
            return true;
        }

        private void OnOpenCase(object sender, RoutedEventArgs e) => OpenEncryptedCase();

        private void OnExportCase(object sender, RoutedEventArgs e) => SaveEncryptedCase();

        private void OnExportMore(object sender, RoutedEventArgs e)
        {
            if (!_engine.Findings.Any())
            { ToastService.Show("No findings to export.", ToastKind.Warn); return; }

            var fmt = VectorDialog.ShowExportPicker();
            if (!string.IsNullOrEmpty(fmt))
                ExportByFormat(fmt);
        }

        private void ExportByFormat(string format)
        {
            if (format == "veccase") { SaveEncryptedCase(); return; }
            if (!_engine.Findings.Any())
            { ToastService.Show("No findings to export.", ToastKind.Warn); return; }

            var target = string.IsNullOrWhiteSpace(_engine.Target) ? TxtTarget.Text.Trim() : _engine.Target;
            var (title, ext, label) = format switch
            {
                "html"   => ("Export HTML Report",       ".html",   "HTML report"),
                "json"   => ("Export JSON Report",       ".json",   "JSON report"),
                "csv"    => ("Export CSV IOC Report",    ".csv",    "CSV report"),
                "md"     => ("Export Markdown Report",   ".md",     "Markdown report"),
                "txt"    => ("Export Text Report",       ".txt",    "Text report"),
                "sarif"  => ("Export SARIF 2.1.0 Report",".sarif",  "SARIF report"),
                "xml"    => ("Export XML Report",        ".xml",    "XML report"),
                "ndjson" => ("Export NDJSON Stream",     ".ndjson", "NDJSON report"),
                _        => ("Export Report",            ".txt",    "Report"),
            };

            var path = VectorSaveDialog.ShowSave(title, $"vector_{target}_{DateTime.Now:yyyyMMdd}", ext);
            if (path is null) return;

            try
            {
                switch (format)
                {
                    case "html":   ReportExporter.ExportHtml(target, _engine.Findings, _engine.RiskScore, path); break;
                    case "json":   ReportExporter.ExportJson(target, _engine.Findings, _engine.RiskScore, path); break;
                    case "csv":    ReportExporter.ExportCsv(target, _engine.Findings, path); break;
                    case "md":     ReportExporter.ExportMarkdown(target, _engine.Findings, _engine.RiskScore, path); break;
                    case "sarif":  ReportExporter.ExportSarif(target, _engine.Findings, _engine.RiskScore, path); break;
                    case "xml":    ReportExporter.ExportXml(target, _engine.Findings, _engine.RiskScore, path); break;
                    case "ndjson": ReportExporter.ExportNdjson(target, _engine.Findings, _engine.RiskScore, path); break;
                    default:       ReportExporter.ExportText(target, _engine.Findings, _engine.RiskScore, path); break;
                }
                HasUnsavedWork = false;
                ToastService.Show($"{label} exported.", ToastKind.Success);
            }
            catch (Exception ex)
            {
                ToastService.Show($"Export failed: {ex.Message}", ToastKind.Error);
            }
        }

        private void OnExportHtml(object sender, RoutedEventArgs e)     => ExportByFormat("html");
        private void OnExportJson(object sender, RoutedEventArgs e)     => ExportByFormat("json");
        private void OnExportText(object sender, RoutedEventArgs e)     => ExportByFormat("txt");
        private void OnExportMarkdown(object sender, RoutedEventArgs e) => ExportByFormat("md");
        private void OnExportCsv(object sender, RoutedEventArgs e)      => ExportByFormat("csv");
    }
}
