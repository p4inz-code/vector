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
                    module   = f.Module,
                    severity = f.Severity.ToString(),
                    title    = f.Title,
                    detail   = f.Detail,
                    fix      = f.Fix,
                    time     = f.Time.ToString("o"),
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
                    sb.AppendLine($"  [{f.Module}]  {f.Title}");
                    sb.AppendLine($"  {f.Detail}");
                    if (!string.IsNullOrWhiteSpace(f.Fix))
                        sb.AppendLine($"  FIX: {f.Fix}");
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
                    sb.AppendLine($"### [{f.Severity}] {f.Title}");
                    sb.AppendLine(f.Detail);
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
            sb.AppendLine("target,module,severity,title,detail,fix,timestamp");
            foreach (var f in findings)
            {
                sb.AppendLine(string.Join(",",
                    Esc(target),
                    Esc(f.Module),
                    Esc(f.Severity.ToString()),
                    Esc(f.Title),
                    Esc(f.Detail),
                    Esc(f.Fix),
                    Esc(f.Time.ToString("o"))));
            }

            File.WriteAllText(outputPath, sb.ToString(), Encoding.UTF8);
            ActivityLog.Add("EXPORT", target, $"CSV saved: {outputPath}");
        }
    }
}
