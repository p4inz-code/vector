namespace Vector
{
    public sealed record DriftNotification(
        string Target,
        int NewCount,
        int ResolvedCount,
        int RiskDelta,
        int CurrentRisk);

    /// <summary>
    /// Isolated background monitor scheduler using its own serialized PythonBridge runner.
    /// Never shares UI state with ScanPage's interactive ScanEngine.
    /// </summary>
    public static class DriftSchedulerService
    {
        private static readonly SemaphoreSlim _runGate = new(1, 1);
        private static DispatcherTimer? _timer;
        private static bool _tickActive;

        public static event Action<DriftNotification>? DriftDetected;
        public static event Action? MonitorsUpdated;

        public static void Start()
        {
            if (_timer is not null) return;
            _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(60) };
            _timer.Tick += async (_, _) => await CheckDueMonitorsAsync();
            _timer.Start();
        }

        public static void Stop()
        {
            _timer?.Stop();
            _timer = null;
        }

        public static async Task CheckDueMonitorsAsync()
        {
            if (_tickActive) return;
            _tickActive = true;
            try
            {
                var due = ScanDatabase.GetDueMonitors(DateTime.UtcNow);
                foreach (var m in due)
                    await ExecuteMonitorAsync(m);
            }
            catch (Exception ex)
            {
                ErrorSystem.Log($"DriftScheduler tick error: {ex.Message}");
            }
            finally
            {
                _tickActive = false;
            }
        }

        public static async Task<DriftNotification?> ExecuteMonitorAsync(MonitorEntry monitor)
        {
            if (!PythonBridge.IsValidTarget(monitor.Target)) return null;
            await _runGate.WaitAsync();
            try
            {
                var mods = ResolveSafeMonitorModules(monitor.Profile);
                var opts = new ScanOptions
                {
                    Depth          = Math.Clamp(monitor.Depth, 1, 2),
                    TimeoutSeconds = 30,
                    Workers        = 12,
                    Modules        = mods,
                    UserAgent      = $"Vector-OSINT/{Brand.Version}",
                };

                var scanId   = ScanDatabase.InsertScan(monitor.Target);
                var collected = new List<ScanFinding>();
                int riskScore = 0;

                using var bridge = new PythonBridge();
                bridge.EventReceived += ev =>
                {
                    switch (ev.Type.ToLowerInvariant())
                    {
                        case "finding":
                            var f = new ScanFinding
                            {
                                Module     = ev.Module,
                                Severity   = Enum.TryParse<Severity>(ev.Severity, true, out var sv) ? sv : Severity.Info,
                                Title      = ev.Title,
                                Detail     = ev.Detail,
                                Evidence   = string.IsNullOrWhiteSpace(ev.Evidence) ? ev.Detail : ev.Evidence,
                                Confidence = string.IsNullOrWhiteSpace(ev.Confidence) ? "Confirmed" : ev.Confidence,
                                Fix        = ev.Fix,
                                Status     = "new",
                            };
                            collected.Add(f);
                            ScanDatabase.InsertFinding(scanId, monitor.Target, f);
                            break;
                        case "risk":
                            riskScore = ev.Score;
                            break;
                    }
                };

                await bridge.StartAsync(monitor.Target, opts);
                if (riskScore == 0 && collected.Count > 0)
                    riskScore = RiskScorer.Calculate(collected);

                ScanDatabase.CompleteScan(scanId, riskScore, collected.Count);

                var (prevRisk, prevFindings) = ScanDatabase.GetPreviousScan(monitor.Target, scanId);
                var diff = ScanDiff.Compare(prevFindings, prevRisk, collected, riskScore);

                ScanDatabase.UpdateMonitorRun(monitor.Id, monitor.IntervalHours, scanId, riskScore, diff.NewCount);
                MonitorsUpdated?.Invoke();

                if (prevFindings.Count > 0 && (diff.NewCount > 0 || diff.RiskDelta > 0))
                {
                    var note = new DriftNotification(
                        monitor.Target,
                        diff.NewCount,
                        diff.ResolvedCount,
                        diff.RiskDelta,
                        riskScore);
                    DriftDetected?.Invoke(note);
                    Application.Current?.Dispatcher.BeginInvoke(() =>
                        TrayService.ShowDriftAlert(note.Target, note.NewCount, note.RiskDelta));
                    return note;
                }
                return null;
            }
            catch (Exception ex)
            {
                ErrorSystem.Log($"Monitor run failed ({monitor.Target}): {ex.Message}");
                return null;
            }
            finally
            {
                _runGate.Release();
            }
        }

        public static string[] ResolveSafeMonitorModules(string profile)
        {
            var raw = ScanEngine.GetModulesForProfile(profile);
            // Exclude noisy brute-force probes on automated background schedules
            return raw.Where(id => id is not "dirbrute" and not "ratelimit").ToArray();
        }
    }
}
