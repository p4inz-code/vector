namespace Vector
{
    public class ScanEngine : IDisposable
    {
        private PythonBridge? _bridge;
        private long          _currentScanId;

        public ObservableCollection<ScanFinding> Findings { get; } = new();
        public ObservableCollection<ScanModule>  Modules  { get; } = new();

        public int    RiskScore    { get; private set; }
        public string RiskLabel    { get; private set; } = "—";
        public bool   IsRunning    { get; private set; }
        public string Target       { get; private set; } = string.Empty;

        public event Action?               Started;
        public event Action<ScanFinding>?  FindingAdded;
        public event Action<int, string>?  RiskUpdated;
        public event Action<ScanModule>?   ModuleUpdated;
        public event Action?               Completed;
        public event Action<string>?       Error;

        // ── Module registry ───────────────────────────────────────────────────
        // (pythonId, displayName, icon, isPro)
        private static readonly (string Id, string Name, string Icon, bool Pro)[] MODULE_DEFS =
        {
            // Free tier — core 8 modules
            ("subdomain",      "Subdomain Enum",         "◈",  false),
            ("dns",            "DNS Recon",               "⬡",  false),
            ("whois",          "WHOIS Lookup",            "◉",  false),
            ("ports",          "Port Scan",               "▣",  false),
            ("tech",           "Tech Fingerprint",        "⬢",  false),
            ("cve",            "CVE Lookup",              "⚠",  false),
            ("headers",        "HTTP Header Audit",       "≡",  false),
            ("ssl",            "SSL / TLS Analysis",      "⛨",  false),
            // Pro tier v1
            ("breach",         "Email Breach Intel",      "✉",  true),
            ("dirbrute",       "Dir & File Discovery",    "⊞",  true),
            ("cors",           "CORS Policy Audit",       "↔",  true),
            ("waf",            "WAF / CDN Detect",        "⊕",  true),
            ("redirect",       "Open Redirect Scan",      "⇢",  true),
            ("tlsdeep",        "TLS Deep Inspection",     "⛔",  true),
            // Pro tier v2 — 15 new modules
            ("api",            "API Endpoint Discovery",  "◎",  true),
            ("httpmethods",    "HTTP Methods Audit",      "⊜",  true),
            ("clickjack",      "Clickjacking Test",       "⊡",  true),
            ("cookies",        "Cookie Security Audit",   "⊟",  true),
            ("infodisclosure", "Info Disclosure Scan",    "⊠",  true),
            ("takeover",       "Subdomain Takeover",      "⊗",  true),
            ("ratelimit",      "Rate Limit Test",         "◷",  true),
            ("mx",             "Email / MX Security",     "◈",  true),
            ("network",        "Network Topology Scan",   "◉",  true),
            ("zonetransfer",   "DNS Zone Transfer",       "◆",  true),
            ("cms",            "CMS Vuln Scanner",        "◇",  true),
            ("certchain",      "SSL Cert Chain Audit",    "◊",  true),
            ("csp",            "CSP Deep Audit",          "○",  true),
            ("geoip",          "GeoIP & ASN Intel",       "◐",  true),
            ("shodan",         "Shodan Passive Intel",    "◑",  true),
        };

        public void InitModules()
        {
            Modules.Clear();
            foreach (var (id, name, icon, pro) in MODULE_DEFS)
            {
                Modules.Add(new ScanModule { Id = id, Name = name, Icon = icon, IsPro = false });
            }
        }

        private string BuildModuleArg()
        {
            return string.Join(",", MODULE_DEFS.Select(m => m.Id));
        }

        public async Task StartAsync(string target, ScanOptions opts)
        {
            if (IsRunning) return;

            Target         = target;
            IsRunning      = true;
            RiskScore      = 0;
            RiskLabel      = "Scanning…";
            Findings.Clear();
            InitModules();

            _currentScanId = ScanDatabase.InsertScan(target);
            opts.Modules   = BuildModuleArg().Split(',');

            Started?.Invoke();
            ActivityLog.Add("SCAN", target, $"Scan started — {Modules.Count} modules");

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
                            Module   = ev.Module,
                            Severity = ParseSeverity(ev.Severity),
                            Title    = ev.Title,
                            Detail   = ev.Detail,
                            Fix      = ev.Fix,
                            Status   = "new",
                        };
                        Findings.Add(finding);
                        ScanDatabase.InsertFinding(_currentScanId, Target, finding);
                        FindingAdded?.Invoke(finding);
                        break;

                    case "status":
                        UpdateModuleStatus(ev.Module, ev.Status);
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

        private void UpdateModuleStatus(string moduleId, string status)
        {
            var mod = Modules.FirstOrDefault(m => m.Id == moduleId);
            if (mod is null) return;
            mod.Status  = status switch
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
