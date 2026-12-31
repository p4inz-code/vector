namespace Vector
{
    public sealed record ExposureChain(
        string Name,
        Severity Severity,
        string Summary,
        string Evidence,
        string PriorityFix);

    /// <summary>
    /// Deterministic multi-signal exposure correlator.
    /// Synthesizes compounding risk chains from independent OSINT findings.
    /// </summary>
    public static class ExposureCorrelator
    {
        public static List<ExposureChain> Analyze(IEnumerable<ScanFinding> findings)
        {
            var list   = findings.ToList();
            var chains = new List<ExposureChain>();

            List<ScanFinding> Match(params string[] keywords) =>
                list.Where(f => keywords.Any(k =>
                    f.Title.Contains(k, StringComparison.OrdinalIgnoreCase) ||
                    f.Module.Contains(k, StringComparison.OrdinalIgnoreCase)))
                    .ToList();

            // 1. Email Spoofing Chain (missing DMARC + missing SPF)
            var dmarc = Match("DMARC");
            var spf   = Match("SPF");
            if (dmarc.Any(f => f.Severity >= Severity.Medium) && spf.Any(f => f.Severity >= Severity.Medium))
            {
                chains.Add(new ExposureChain(
                    "Email Spoofing & Phishing Chain",
                    Severity.High,
                    "Both DMARC and SPF protections are missing or weak, allowing trivial domain impersonation.",
                    string.Join(" + ", dmarc.Concat(spf).Select(f => f.Title).Distinct().Take(3)),
                    "Publish a strict SPF record (-all) and DMARC policy (p=quarantine or p=reject)."));
            }

            // 2. Session Exfiltration Chain (CORS + Cookie weakness)
            var cors   = Match("CORS", "Wildcard");
            var cookie = Match("HttpOnly", "SameSite", "Secure flag");
            if (cors.Any(f => f.Severity >= Severity.Medium) && cookie.Any(f => f.Severity >= Severity.Medium))
            {
                chains.Add(new ExposureChain(
                    "Cross-Origin Session Exfiltration Chain",
                    Severity.Critical,
                    "Permissive CORS combined with weak cookie flags enables cross-site token or session theft.",
                    string.Join(" + ", cors.Concat(cookie).Select(f => f.Title).Distinct().Take(3)),
                    "Restrict Access-Control-Allow-Origin to trusted origins and enforce HttpOnly + Secure + SameSite cookies."));
            }

            // 3. Transport Downgrade / MitM Chain (Missing HSTS + TLS/Cert issue)
            var hsts = Match("HSTS");
            var tls  = Match("TLSv1.0", "TLSv1.1", "Expired", "Self-signed", "Weak cipher");
            if (hsts.Any() && tls.Any(f => f.Severity >= Severity.Medium))
            {
                chains.Add(new ExposureChain(
                    "Transport Downgrade & MitM Chain",
                    Severity.High,
                    "Missing HSTS paired with weak or misconfigured TLS allows active downgrade interception.",
                    string.Join(" + ", hsts.Concat(tls).Select(f => f.Title).Distinct().Take(3)),
                    "Enforce TLS 1.2+/1.3 only and add Strict-Transport-Security with includeSubDomains."));
            }

            // 4. Secret / Config Exposure + Outdated Stack Chain
            var leaks = Match(".env", "Secret", "API key", "Password", "Actuator", "Config");
            var cves  = Match("CVE-");
            if (leaks.Any(f => f.Severity >= Severity.High))
            {
                chains.Add(new ExposureChain(
                    "Direct Credential / Config Compromise",
                    Severity.Critical,
                    cves.Any()
                        ? "Exposed sensitive configuration/secrets alongside known CVEs creates immediate exploit paths."
                        : "Publicly reachable configuration or secret artifacts expose internal credentials.",
                    string.Join(" + ", leaks.Concat(cves).Select(f => f.Title).Distinct().Take(3)),
                    "Revoke exposed credentials immediately and block public access to config/env endpoints."));
            }

            return chains;
        }
    }
}
