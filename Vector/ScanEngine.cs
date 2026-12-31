namespace Vector
{
    public class ScanEngine : IDisposable
    {
        private PythonBridge? _bridge;
        private long          _currentScanId;

        public ObservableCollection<ScanFinding> Findings { get; } = new();
        public ObservableCollection<ScanModule>  Modules  { get; } = new();
        public ObservableCollection<ModuleGroup> Groups   { get; } = new();

        public int    RiskScore     { get; private set; }
        public string RiskLabel     { get; private set; } = "—";
        public bool   IsRunning     { get; private set; }
        public string Target        { get; private set; } = string.Empty;
        public long   CurrentScanId => _currentScanId;

        public event Action?               Started;
        public event Action<ScanFinding>?  FindingAdded;
        public event Action<int, string>?  RiskUpdated;
        public event Action<ScanModule>?   ModuleUpdated;
        public event Action?               Completed;
        public event Action<string>?       Error;

        // ── Module registry ───────────────────────────────────────────────────
        // (pythonId, displayName, category)
        private static readonly (string Id, string Name, string Category)[] MODULE_DEFS =
        {
            // Passive Recon (16)
            ("subdomain",      "Subdomain Enum",         "Passive Recon"),
            ("dns",            "DNS Recon",              "Passive Recon"),
            ("whois",          "WHOIS Lookup",           "Passive Recon"),
            ("ssl",            "SSL / TLS Analysis",     "Passive Recon"),
            ("headers",        "HTTP Header Audit",      "Passive Recon"),
            ("waf",            "WAF / CDN Detect",       "Passive Recon"),
            ("breach",         "Email Breach Intel",     "Passive Recon"),
            ("tlsdeep",        "TLS Deep Inspection",    "Passive Recon"),
            ("mx",             "Email / MX Security",    "Passive Recon"),
            ("geoip",          "GeoIP & ASN Intel",      "Passive Recon"),
            ("shodan",         "Shodan Passive Intel",   "Passive Recon"),
            ("certchain",      "SSL Cert Chain Audit",   "Passive Recon"),
            ("wayback",        "Wayback URL Intel",      "Passive Recon"),
            ("cloud_enum",     "Cloud Bucket Enum",      "Passive Recon"),
            ("origin_intel",   "Origin IP Discovery",    "Passive Recon"),
            ("asn_bgp",        "ASN & BGP RPKI Audit",   "Passive Recon"),
            // Web & Policy (10)
            ("cors",           "CORS Policy Audit",      "Web & Policy"),
            ("redirect",       "Open Redirect Scan",     "Web & Policy"),
            ("clickjack",      "Clickjacking Test",      "Web & Policy"),
            ("cookies",        "Cookie Security Audit",  "Web & Policy"),
            ("csp",            "CSP Deep Audit",         "Web & Policy"),
            ("httpmethods",    "HTTP Methods Audit",     "Web & Policy"),
            ("api",            "API Endpoint Discovery", "Web & Policy"),
            ("cms",            "CMS Vuln Scanner",       "Web & Policy"),
            ("webquality",     "Web Quality & Hygiene",  "Web & Policy"),
            ("wellknown_oidc", "Well-Known & OIDC",      "Web & Policy"),
            // Network & DNS (5)
            ("ports",          "Port Scan",              "Network & DNS"),
            ("network",        "Network Topology Scan",  "Network & DNS"),
            ("zonetransfer",   "DNS Zone Transfer",      "Network & DNS"),
            ("takeover",       "Subdomain Takeover",     "Network & DNS"),
            ("ratelimit",      "Rate Limit Test",        "Network & DNS"),
            // Deep & CVE (5)
            ("tech",           "Tech Fingerprint",       "Deep & CVE"),
            ("infodisclosure", "Info Disclosure Scan",   "Deep & CVE"),
            ("cve",            "CVE Lookup",             "Deep & CVE"),
            ("dirbrute",       "Dir & File Discovery",   "Deep & CVE"),
            ("js_secrets",     "JS Secret & Map Audit",  "Deep & CVE"),
        };

        public void InitModules()
        {
            Modules.Clear();
            Groups.Clear();
            var groupMap = new Dictionary<string, ModuleGroup>();
            foreach (var (id, name, category) in MODULE_DEFS)
            {
                var mod = new ScanModule { Id = id, Name = name, Category = category, IsEnabled = true };
                Modules.Add(mod);
                if (!groupMap.TryGetValue(category, out var grp))
                {
                    grp = new ModuleGroup { Name = category, IsExpanded = true };
                    groupMap[category] = grp;
                    Groups.Add(grp);
                }
                grp.Modules.Add(mod);
                mod.PropertyChanged += (_, e) =>
                {
                    if (e.PropertyName == nameof(ScanModule.IsEnabled))
                        grp.SyncHeader();
                };
            }
        }

        public static bool MatchesProfile(string profile, string modId, string modCategory)
        {
            var p = (profile ?? "all").Trim().ToLowerInvariant();
            if (p == "passive" || p.StartsWith("passive osint"))
                return modCategory == "Passive Recon";
            if (p == "web" || p.StartsWith("web surface"))
                return modCategory == "Web & Policy";
            if (p == "network" || p.StartsWith("network & dns"))
                return modCategory == "Network & DNS";
            if (p == "deep" || p.StartsWith("deep & cve"))
                return modCategory == "Deep & CVE";
            if (p == "quick" || p.StartsWith("quick triage"))
                return modId is "dns" or "whois" or "ssl" or "headers" or "waf" or "geoip" or "origin_intel";
            if (p == "email" || p.StartsWith("email & dns auth"))
                return modId is "dns" or "mx" or "zonetransfer" or "breach";
            if (p == "tls" || p.StartsWith("tls & certs"))
                return modId is "ssl" or "tlsdeep" or "certchain";
            return true;
        }

        public static string[] GetModulesForProfile(string profile)
            => MODULE_DEFS.Where(m => MatchesProfile(profile, m.Id, m.Category)).Select(m => m.Id).ToArray();

        public void ApplyProfile(string profile)
        {
            foreach (var mod in Modules)
                mod.IsEnabled = MatchesProfile(profile, mod.Id, mod.Category);
            foreach (var g in Groups) g.SyncHeader();
        }

        private string[] GetSelectedModuleIds()
            => Modules.Where(m => m.IsEnabled).Select(m => m.Id).ToArray();

        public async Task StartAsync(string target, ScanOptions opts)
        {
            if (IsRunning) return;
            if (Modules.Count == 0) InitModules();

            var selected = GetSelectedModuleIds();
            if (selected.Length == 0)
            {
                Error?.Invoke("Select at least one module to run.");
                return;
            }

            foreach (var m in Modules)
            {
                m.ElapsedMs    = 0;
                m.FindingCount = 0;
                m.Running      = false;
                m.Status       = m.IsEnabled ? "Queued" : "Skipped";
            }

            Target         = target;
            IsRunning      = true;
            RiskScore      = 0;
            RiskLabel      = "Scanning…";
            Findings.Clear();

            _currentScanId = ScanDatabase.InsertScan(target);
            opts.Modules   = selected;

            Started?.Invoke();
            ActivityLog.Add("SCAN", target, $"Scan started — {selected.Length} modules");

            _bridge = new PythonBridge();
            _bridge.EventReceived += OnEvent;
            _bridge.Exited        += OnExited;

            try
            {
                await _bridge.StartAsync(target, opts);
            }
            catch (Exception ex)
            {
                IsRunning = false;
                Error?.Invoke(ex.Message);
                ErrorSystem.Handle(ex);
            }
        }

        public void Cancel()
        {
            _bridge?.Cancel();
            IsRunning = false;
            ScanDatabase.CompleteScan(_currentScanId, RiskScore, Findings.Count);
            ActivityLog.Add("SCAN", Target, "Scan cancelled by user");
        }

        private void OnEvent(ScanEvent ev)
        {
            Application.Current.Dispatcher.BeginInvoke(() =>
            {
                switch (ev.Type.ToLower())
                {
                    case "finding":
                        var finding = new ScanFinding
                        {
                            Module     = ev.Module,
                            Severity   = ParseSeverity(ev.Severity),
                            Title      = ev.Title,
                            Detail     = ev.Detail,
                            Evidence   = string.IsNullOrWhiteSpace(ev.Evidence) ? ev.Detail : ev.Evidence,
                            Confidence = string.IsNullOrWhiteSpace(ev.Confidence) ? "Confirmed" : ev.Confidence,
                            Fix        = ev.Fix,
                            Status     = "new",
                        };
                        Findings.Add(finding);
                        ScanDatabase.InsertFinding(_currentScanId, Target, finding);
                        FindingAdded?.Invoke(finding);
                        break;

                    case "status":
                        UpdateModuleStatus(ev.Module, ev.Status, ev.Elapsed_Ms, ev.Count);
                        break;

                    case "risk":
                        RiskScore = ev.Score;
                        RiskLabel = RiskScorer.Label(ev.Score);
                        RiskUpdated?.Invoke(RiskScore, RiskLabel);
                        break;

                    case "done":
                        IsRunning = false;
                        ScanDatabase.CompleteScan(_currentScanId, RiskScore, Findings.Count);
                        ActivityLog.Add("SCAN", Target,
                            $"Scan complete — {Findings.Count} findings, risk {RiskScore}");
                        Completed?.Invoke();
                        break;

                    case "error":
                        Error?.Invoke(ev.Detail);
                        break;
                }
            });
        }

        private void UpdateModuleStatus(string moduleId, string status, int elapsedMs = 0, int count = 0)
        {
            var mod = Modules.FirstOrDefault(m => m.Id == moduleId);
            if (mod is null) return;
            mod.ElapsedMs    = elapsedMs;
            mod.FindingCount = count;
            mod.Status       = status switch
            {
                "running" => "Running",
                "done"    => "Done",
                "error"   => "Error",
                _         => status
            };
            mod.Running = status == "running";
            ModuleUpdated?.Invoke(mod);
        }

        private void OnExited(int code)
        {
            Application.Current.Dispatcher.BeginInvoke(() =>
            {
                IsRunning = false;
                ScanDatabase.CompleteScan(_currentScanId, RiskScore, Findings.Count);
                if (code != 0)
                    Error?.Invoke($"Engine exited with code {code}. Check logs.");
            });
        }

        private static Severity ParseSeverity(string s) => s.ToLower() switch
        {
            "critical" => Severity.Critical,
            "high"     => Severity.High,
            "medium"   => Severity.Medium,
            "low"      => Severity.Low,
            _          => Severity.Info,
        };

        public void Dispose() => _bridge?.Dispose();
    }
}
