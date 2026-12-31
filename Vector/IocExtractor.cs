using System.Text.RegularExpressions;

namespace Vector
{
    public sealed record IocSummary(
        List<string> Ips,
        List<string> Hosts,
        List<string> Cves,
        List<string> Emails)
    {
        public int TotalCount => Ips.Count + Hosts.Count + Cves.Count + Emails.Count;

        public string FormatText()
        {
            var sb = new StringBuilder();
            void Section(string name, List<string> items)
            {
                if (items.Count == 0) return;
                sb.AppendLine($"[{name} ({items.Count})]");
                foreach (var x in items) sb.AppendLine(x);
                sb.AppendLine();
            }
            Section("IP Addresses", Ips);
            Section("Hosts & Subdomains", Hosts);
            Section("CVEs", Cves);
            Section("Emails", Emails);
            return sb.Length > 0 ? sb.ToString().TrimEnd() : "No IOCs extracted from current findings.";
        }
    }

    /// <summary>
    /// Extracts unique IPv4 addresses, hostnames across arbitrary TLDs, CVEs, and email addresses from scan findings.
    /// </summary>
    public static partial class IocExtractor
    {
        private static readonly HashSet<string> FileExtNoise = new(StringComparer.OrdinalIgnoreCase)
        {
            "js", "mjs", "cjs", "jsx", "ts", "tsx", "json", "map", "css", "scss", "less",
            "html", "htm", "xml", "txt", "md", "yml", "yaml", "toml", "ini", "conf", "env",
            "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "woff", "woff2", "ttf", "eot",
            "pdf", "zip", "gz", "tar", "bak", "old", "sql", "db", "log", "php", "asp", "aspx",
            "jsp", "py", "cs", "dll", "exe", "so", "sh", "bat", "ps1", "lock",
        };

        [GeneratedRegex(@"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")]
        private static partial Regex IpRegex();

        [GeneratedRegex(@"\bCVE-\d{4}-\d{4,7}\b", RegexOptions.IgnoreCase)]
        private static partial Regex CveRegex();

        [GeneratedRegex(@"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b")]
        private static partial Regex EmailRegex();

        [GeneratedRegex(@"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", RegexOptions.IgnoreCase)]
        private static partial Regex HostRegex();

        public static bool IsValidExtractedHost(string candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate) || candidate.Length > 253) return false;
            var dot = candidate.LastIndexOf('.');
            if (dot < 1 || dot == candidate.Length - 1) return false;
            var tld = candidate[(dot + 1)..];
            if (FileExtNoise.Contains(tld)) return false;
            // Reject common package/file patterns like node_modules or index.html
            var first = candidate[..dot];
            if (first.Equals("v1", StringComparison.OrdinalIgnoreCase) ||
                first.Equals("v2", StringComparison.OrdinalIgnoreCase)) return false;
            return true;
        }

        public static IocSummary Extract(IEnumerable<ScanFinding> findings)
        {
            var ips    = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            var hosts  = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            var cves   = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            var emails = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var f in findings)
            {
                var blob = $"{f.Title}\n{f.Detail}\n{f.Evidence}";
                foreach (Match m in IpRegex().Matches(blob))    ips.Add(m.Value);
                foreach (Match m in CveRegex().Matches(blob))   cves.Add(m.Value.ToUpperInvariant());
                foreach (Match m in EmailRegex().Matches(blob)) emails.Add(m.Value.ToLowerInvariant());
                foreach (Match m in HostRegex().Matches(blob))
                {
                    var h = m.Value.ToLowerInvariant();
                    if (!ips.Contains(h) && IsValidExtractedHost(h))
                        hosts.Add(h);
                }
            }

            return new IocSummary(ips.ToList(), hosts.ToList(), cves.ToList(), emails.ToList());
        }
    }
}
