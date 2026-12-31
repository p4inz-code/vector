namespace Vector
{
    public static class ReportExporter
    {
        // ── JSON export ───────────────────────────────────────────────────────
        public static void ExportJson(
            string target,
            IEnumerable<ScanFinding> findings,
            int riskScore,
            string outputPath)
        {
            var list = findings.ToList();
            var doc = new
            {
                tool       = $"{Brand.Name} v{Brand.Version}",
                generated  = DateTime.UtcNow.ToString("o"),
                target,
                riskScore,
                riskLabel  = RiskScorer.Label(riskScore),
                findings   = list.Select(f => new
                {
                    module     = f.Module,
                    severity   = f.Severity.ToString(),
                    status     = f.Status,
                    title      = f.Title,
                    detail     = f.Detail,
                    evidence   = f.Evidence,
                    confidence = f.Confidence,
                    fix        = f.Fix,
                    note       = f.Note,
                    time       = f.Time.ToString("o"),
                })
            };
            var json = JsonSerializer.Serialize(doc, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(outputPath, json, Encoding.UTF8);
            ActivityLog.Add("EXPORT", target, $"JSON saved: {outputPath}");
        }

        // ── Plain-text report ─────────────────────────────────────────────────
        public static void ExportText(
            string target,
            IEnumerable<ScanFinding> findings,
            int riskScore,
            string outputPath)
        {
            var list = findings.ToList();
            var sb   = new StringBuilder();

            sb.AppendLine("═══════════════════════════════════════════════════════════");
            sb.AppendLine($"  {Brand.Name} v{Brand.Version} — Security Assessment Report");
            sb.AppendLine($"  {Brand.Studio}  |  {Brand.Discord}");
            sb.AppendLine("═══════════════════════════════════════════════════════════");
            sb.AppendLine($"  Target     : {target}");
            sb.AppendLine($"  Generated  : {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
            sb.AppendLine($"  Risk Score : {riskScore} / 100  ({RiskScorer.Label(riskScore)})");
            sb.AppendLine($"  Findings   : {list.Count}  " +
                          $"(Critical: {list.Count(f => f.Severity == Severity.Critical)}, " +
                          $"High: {list.Count(f => f.Severity == Severity.High)}, " +
                          $"Medium: {list.Count(f => f.Severity == Severity.Medium)}, " +
                          $"Low: {list.Count(f => f.Severity == Severity.Low)})");
            sb.AppendLine("═══════════════════════════════════════════════════════════");
            sb.AppendLine();

            foreach (var sev in new[] { Severity.Critical, Severity.High, Severity.Medium, Severity.Low, Severity.Info })
            {
                var group = list.Where(f => f.Severity == sev).ToList();
                if (!group.Any()) continue;

                sb.AppendLine($"── {sev.ToString().ToUpper()} ({group.Count}) ──────────────────────────────────────");
                sb.AppendLine();
                foreach (var f in group)
                {
                    sb.AppendLine($"  [{f.Module}]  {f.Title}  ({f.Confidence} | {f.Status})");
                    sb.AppendLine($"  {f.Detail}");
                    if (!string.IsNullOrWhiteSpace(f.Evidence))
                        sb.AppendLine($"  EVIDENCE: {f.Evidence}");
                    if (!string.IsNullOrWhiteSpace(f.Fix))
                        sb.AppendLine($"  FIX: {f.Fix}");
                    if (!string.IsNullOrWhiteSpace(f.Note))
                        sb.AppendLine($"  NOTE: {f.Note}");
                    sb.AppendLine();
                }
            }

            sb.AppendLine("═══════════════════════════════════════════════════════════");
            sb.AppendLine("  For authorized security assessment use only.");
            sb.AppendLine($"  {Brand.Copyright}");
            sb.AppendLine("═══════════════════════════════════════════════════════════");

            File.WriteAllText(outputPath, sb.ToString(), Encoding.UTF8);
            ActivityLog.Add("EXPORT", target, $"Text report saved: {outputPath}");
        }

        // ── Markdown report ───────────────────────────────────────────────────
        public static void ExportMarkdown(
            string target,
            IEnumerable<ScanFinding> findings,
            int riskScore,
            string outputPath)
        {
            var list = findings.ToList();
            var sb   = new StringBuilder();

            sb.AppendLine($"# {Brand.Name} Security Report");
            sb.AppendLine($"> {Brand.Studio} — {Brand.Discord}");
            sb.AppendLine();
            sb.AppendLine($"**Target:** `{target}`  ");
            sb.AppendLine($"**Date:** {DateTime.Now:yyyy-MM-dd HH:mm}  ");
            sb.AppendLine($"**Risk Score:** {riskScore}/100 — {RiskScorer.Label(riskScore)}  ");
            sb.AppendLine($"**Total Findings:** {list.Count}  ");
            sb.AppendLine();
            sb.AppendLine("---");
            sb.AppendLine();

            foreach (var grp in list.GroupBy(f => f.Module))
            {
                sb.AppendLine($"## {grp.Key}");
                sb.AppendLine();
                foreach (var f in grp)
                {
                    sb.AppendLine($"### [{f.Severity}] {f.Title} ({f.Confidence})");
                    sb.AppendLine(f.Detail);
                    if (!string.IsNullOrWhiteSpace(f.Evidence))
                    {
                        sb.AppendLine();
                        sb.AppendLine($"**Evidence:** `{f.Evidence}`");
                    }
                    if (!string.IsNullOrWhiteSpace(f.Fix))
                    {
                        sb.AppendLine();
                        sb.AppendLine($"**Fix:** {f.Fix}");
                    }
                    sb.AppendLine();
                }
            }

            sb.AppendLine("---");
            sb.AppendLine($"*{Brand.FullCredit}*");

            File.WriteAllText(outputPath, sb.ToString(), Encoding.UTF8);
            ActivityLog.Add("EXPORT", target, $"Markdown saved: {outputPath}");
        }

        // ── CSV IOC export ────────────────────────────────────────────────────
        public static void ExportCsv(
            string target,
            IEnumerable<ScanFinding> findings,
            string outputPath)
        {
            static string Esc(string? s)
            {
                if (string.IsNullOrEmpty(s)) return "\"\"";
                // Neutralize spreadsheet formula injection (=, +, -, @)
                if (s[0] is '=' or '+' or '-' or '@') s = "'" + s;
                return "\"" + s.Replace("\"", "\"\"") + "\"";
            }

            var sb = new StringBuilder();
            sb.AppendLine("target,module,severity,title,detail,fix,timestamp,evidence,confidence");
            foreach (var f in findings)
            {
                sb.AppendLine(string.Join(",",
                    Esc(target),
                    Esc(f.Module),
                    Esc(f.Severity.ToString()),
                    Esc(f.Title),
                    Esc(f.Detail),
                    Esc(f.Fix),
                    Esc(f.Time.ToString("o")),
                    Esc(f.Evidence),
                    Esc(f.Confidence)));
            }

            File.WriteAllText(outputPath, sb.ToString(), Encoding.UTF8);
            ActivityLog.Add("EXPORT", target, $"CSV saved: {outputPath}");
        }

        // ── Standalone HTML Executive Report (printable to PDF) ──────────────
        public static void ExportHtml(
            string target,
            IEnumerable<ScanFinding> findings,
            int riskScore,
            string outputPath)
        {
            static string H(string? s) => System.Net.WebUtility.HtmlEncode(s ?? string.Empty);

            var list = findings.ToList();
            var sb   = new StringBuilder();
            sb.AppendLine("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
            sb.AppendLine($"<title>Vector OSINT Report — {H(target)}</title>");
            sb.AppendLine("<style>body{font-family:system-ui,-apple-system,sans-serif;background:#09090b;color:#f4f4f5;max-width:960px;margin:32px auto;padding:0 20px;line-height:1.5}h1{font-size:22px;margin:0 0 6px}pre,code{font-family:ui-monospace,Consolas,monospace;background:#181920;padding:2px 6px;border-radius:4px}pre{padding:12px;overflow:auto;border:1px solid #27272a}.meta{color:#a1a1aa;font-size:13px;margin-bottom:24px}.card{background:#111217;border:1px solid #27272a;border-radius:6px;padding:16px;margin-bottom:12px}.sev{display:inline-block;font-size:11px;font-weight:700;padding:2px 8px;border-radius:3px;margin-right:8px}.Critical{background:#2a1215;color:#ef4444}.High{background:#291d0b;color:#f59e0b}.Medium{background:#181920;color:#e4e4e7}.Low{background:#101d33;color:#3b82f6}.Info{background:#181920;color:#8e8e98}@media print{body{background:#fff;color:#09090b}.card{border-color:#d4d4d8;background:#fff}}</style>");
            sb.AppendLine("</head><body>");
            sb.AppendLine($"<h1>{H(Brand.FullName)} Report</h1>");
            sb.AppendLine($"<div class=\"meta\">Target: <code>{H(target)}</code> | Date: {DateTime.Now:yyyy-MM-dd HH:mm} | Risk: <strong>{riskScore}/100 ({H(RiskScorer.Label(riskScore))})</strong> | Findings: {list.Count}</div>");

            foreach (var f in list)
            {
                sb.AppendLine("<div class=\"card\">");
                sb.AppendLine($"<div><span class=\"sev {H(f.Severity.ToString())}\">{H(f.Severity.ToString().ToUpper())}</span><strong>{H(f.Title)}</strong> <code>{H(f.Module)}</code></div>");
                sb.AppendLine($"<p>{H(f.Detail)}</p>");
                if (!string.IsNullOrWhiteSpace(f.Evidence))
                    sb.AppendLine($"<pre>{H(f.Evidence)}</pre>");
                if (!string.IsNullOrWhiteSpace(f.Fix))
                    sb.AppendLine($"<div><strong>Fix:</strong> {H(f.Fix)}</div>");
                sb.AppendLine("</div>");
            }

            sb.AppendLine($"<p class=\"meta\">{H(Brand.Copyright)}</p></body></html>");
            File.WriteAllText(outputPath, sb.ToString(), Encoding.UTF8);
            ActivityLog.Add("EXPORT", target, $"HTML saved: {outputPath}");
        }

        // ── SARIF 2.1.0 export ────────────────────────────────────────────────
        public static void ExportSarif(
            string target,
            IEnumerable<ScanFinding> findings,
            int riskScore,
            string outputPath)
        {
            var list = findings.ToList();
            var sarif = new Dictionary<string, object?>
            {
                ["$schema"] = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
                ["version"] = "2.1.0",
                ["runs"] = new[]
                {
                    new Dictionary<string, object?>
                    {
                        ["tool"] = new
                        {
                            driver = new
                            {
                                name           = Brand.Name,
                                version        = Brand.Version,
                                informationUri = $"https://github.com/{Brand.GitHubRepo}",
                            }
                        },
                        ["results"] = list.Select(f => new
                        {
                            ruleId  = $"vector/{f.Module}",
                            level   = f.Severity switch
                            {
                                Severity.Critical or Severity.High => "error",
                                Severity.Medium                    => "warning",
                                _                                  => "note",
                            },
                            message = new { text = $"{f.Title}: {f.Detail}" },
                            locations = new[]
                            {
                                new
                                {
                                    physicalLocation = new
                                    {
                                        artifactLocation = new { uri = target }
                                    }
                                }
                            },
                            properties = new
                            {
                                severity   = f.Severity.ToString(),
                                confidence = f.Confidence,
                                evidence   = f.Evidence,
                                fix        = f.Fix,
                                riskScore,
                                timestamp  = f.Time.ToString("o"),
                            }
                        }).ToArray()
                    }
                }
            };
            var json = JsonSerializer.Serialize(sarif, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(outputPath, json, Encoding.UTF8);
            ActivityLog.Add("EXPORT", target, $"SARIF saved: {outputPath}");
        }

        // ── XML report ────────────────────────────────────────────────────────
        public static void ExportXml(
            string target,
            IEnumerable<ScanFinding> findings,
            int riskScore,
            string outputPath)
        {
            var list = findings.ToList();
            var doc = new System.Xml.Linq.XDocument(
                new System.Xml.Linq.XElement("vectorReport",
                    new System.Xml.Linq.XAttribute("tool", $"{Brand.Name} v{Brand.Version}"),
                    new System.Xml.Linq.XAttribute("target", target),
                    new System.Xml.Linq.XAttribute("riskScore", riskScore),
                    new System.Xml.Linq.XAttribute("riskLabel", RiskScorer.Label(riskScore)),
                    new System.Xml.Linq.XAttribute("generated", DateTime.UtcNow.ToString("o")),
                    list.Select(f => new System.Xml.Linq.XElement("finding",
                        new System.Xml.Linq.XAttribute("module", f.Module),
                        new System.Xml.Linq.XAttribute("severity", f.Severity.ToString()),
                        new System.Xml.Linq.XAttribute("confidence", f.Confidence),
                        new System.Xml.Linq.XElement("title", f.Title),
                        new System.Xml.Linq.XElement("detail", f.Detail),
                        new System.Xml.Linq.XElement("evidence", f.Evidence),
                        new System.Xml.Linq.XElement("fix", f.Fix),
                        new System.Xml.Linq.XElement("time", f.Time.ToString("o"))
                    ))));
            doc.Save(outputPath);
            ActivityLog.Add("EXPORT", target, $"XML saved: {outputPath}");
        }

        // ── NDJSON stream export ──────────────────────────────────────────────
        public static void ExportNdjson(
            string target,
            IEnumerable<ScanFinding> findings,
            int riskScore,
            string outputPath)
        {
            var sb = new StringBuilder();
            foreach (var f in findings)
            {
                sb.AppendLine(JsonSerializer.Serialize(new
                {
                    target,
                    riskScore,
                    module     = f.Module,
                    severity   = f.Severity.ToString(),
                    status     = f.Status,
                    title      = f.Title,
                    detail     = f.Detail,
                    evidence   = f.Evidence,
                    confidence = f.Confidence,
                    fix        = f.Fix,
                    note       = f.Note,
                    time       = f.Time.ToString("o"),
                }));
            }
            File.WriteAllText(outputPath, sb.ToString(), Encoding.UTF8);
            ActivityLog.Add("EXPORT", target, $"NDJSON saved: {outputPath}");
        }
    }
}
