using System.Text.RegularExpressions;

namespace Vector
{
    public enum GraphLayerFilter { All, Infrastructure, WebAndAuth, CriticalChains }

    public enum GraphNodeKind { Target, Host, Ip, Asn, Surface, Finding, Chain }

    public sealed record GraphNode(
        string Id,
        int Column,
        GraphNodeKind Kind,
        string Label,
        string SubLabel,
        Severity Severity,
        List<ScanFinding> LinkedFindings);

    public sealed record GraphEdge(string FromId, string ToId, string Relation);

    public sealed record EntityGraph(List<GraphNode> Nodes, List<GraphEdge> Edges);

    /// <summary>
    /// Builds a deterministic 5-column layered DAG connecting Target -> Hosts -> IPs/ASNs -> Surfaces -> Findings/Chains.
    /// </summary>
    public static partial class EntityGraphBuilder
    {
        [GeneratedRegex(@"\bAS\d{1,8}\b", RegexOptions.IgnoreCase)]
        private static partial Regex AsnRegex();

        [GeneratedRegex(@"\b(?:tcp/|port\s+)(\d{2,5})\b", RegexOptions.IgnoreCase)]
        private static partial Regex PortRegex();

        public static EntityGraph Build(
            string target,
            IEnumerable<ScanFinding> findings,
            IocSummary iocs,
            IEnumerable<ExposureChain> chains,
            GraphLayerFilter layer = GraphLayerFilter.All)
        {
            var allFindings = findings.ToList();
            var allChains   = chains.ToList();
            var nodes       = new Dictionary<string, GraphNode>(StringComparer.OrdinalIgnoreCase);
            var edges       = new List<GraphEdge>();
            var edgeKeys    = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void AddEdge(string from, string to, string rel)
            {
                if (!nodes.ContainsKey(from) || !nodes.ContainsKey(to)) return;
                var k = $"{from}->{to}";
                if (edgeKeys.Add(k)) edges.Add(new GraphEdge(from, to, rel));
            }

            GraphNode EnsureNode(string id, int col, GraphNodeKind kind, string label, string sub, Severity sev, List<ScanFinding>? linked = null)
            {
                if (!nodes.TryGetValue(id, out var existing))
                {
                    existing = new GraphNode(id, col, kind, label, sub, sev, linked ?? new List<ScanFinding>());
                    nodes[id] = existing;
                }
                else if (linked is not null)
                {
                    foreach (var f in linked)
                        if (!existing.LinkedFindings.Contains(f)) existing.LinkedFindings.Add(f);
                }
                return existing;
            }

            var rootLabel = string.IsNullOrWhiteSpace(target) ? "target" : target;
            var maxSev    = allFindings.Any() ? allFindings.Max(f => f.Severity) : Severity.Info;
            const string rootId = "root:target";
            EnsureNode(rootId, 0, GraphNodeKind.Target, rootLabel, $"{allFindings.Count} finding(s)", maxSev, allFindings.Take(5).ToList());

            if (layer == GraphLayerFilter.CriticalChains)
            {
                foreach (var c in allChains)
                {
                    var cid = $"chain:{c.Name}";
                    EnsureNode(cid, 4, GraphNodeKind.Chain, c.Name, c.Severity.ToString().ToUpper(), c.Severity,
                        allFindings.Where(f => f.Severity >= Severity.High).Take(4).ToList());
                    AddEdge(rootId, cid, "chain");
                }
                foreach (var f in allFindings.Where(x => x.Severity >= Severity.High).Take(10))
                {
                    var fid = $"find:{f.Module}:{f.Title}";
                    EnsureNode(fid, 4, GraphNodeKind.Finding, f.Title, f.Module, f.Severity, new List<ScanFinding> { f });
                    AddEdge(rootId, fid, f.Severity.ToString());
                }
                return new EntityGraph(nodes.Values.ToList(), edges);
            }

            // Column 1: Subdomains & Hosts (excluding exact root)
            var subHosts = iocs.Hosts
                .Where(h => !h.Equals(rootLabel, StringComparison.OrdinalIgnoreCase))
                .Take(10)
                .ToList();
            foreach (var h in subHosts)
            {
                var relFindings = allFindings.Where(f =>
                    f.Title.Contains(h, StringComparison.OrdinalIgnoreCase) ||
                    f.Detail.Contains(h, StringComparison.OrdinalIgnoreCase)).ToList();
                var hSev = relFindings.Any() ? relFindings.Max(f => f.Severity) : Severity.Info;
                var hid  = $"host:{h}";
                EnsureNode(hid, 1, GraphNodeKind.Host, h, $"{relFindings.Count} signal(s)", hSev, relFindings);
                AddEdge(rootId, hid, "host");
            }

            // Column 2: IPs & ASNs
            var ipList = iocs.Ips.Take(8).ToList();
            foreach (var ip in ipList)
            {
                var rel = allFindings.Where(f => f.Detail.Contains(ip) || f.Evidence.Contains(ip)).ToList();
                var sev = rel.Any() ? rel.Max(f => f.Severity) : Severity.Info;
                var nid = $"ip:{ip}";
                EnsureNode(nid, 2, GraphNodeKind.Ip, ip, "IPv4", sev, rel);
                AddEdge(rootId, nid, "resolves");
            }

            var asnSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in allFindings.Where(x => x.Module is "asn_bgp" or "geoip" or "geoip_lookup"))
            {
                foreach (Match m in AsnRegex().Matches($"{f.Title} {f.Detail}"))
                {
                    var asn = m.Value.ToUpperInvariant();
                    if (!asnSet.Add(asn) || asnSet.Count > 4) continue;
                    var aid = $"asn:{asn}";
                    EnsureNode(aid, 2, GraphNodeKind.Asn, asn, f.Module, f.Severity, new List<ScanFinding> { f });
                    if (ipList.Count > 0) AddEdge($"ip:{ipList[0]}", aid, "announced by");
                    else AddEdge(rootId, aid, "ASN");
                }
            }

            // Column 3: Exposed Surfaces (Ports, Cloud, OIDC, JS)
            if (layer is GraphLayerFilter.All or GraphLayerFilter.Infrastructure)
            {
                foreach (var f in allFindings.Where(x => x.Module is "port_scan" or "ports" or "shodan" or "shodan_passive" or "cloud_enum" or "origin_intel").Take(8))
                {
                    var sid = $"surf:{f.Module}:{f.Title}";
                    EnsureNode(sid, 3, GraphNodeKind.Surface, f.Title, f.Module, f.Severity, new List<ScanFinding> { f });
                    var parent = ipList.Count > 0 ? $"ip:{ipList[0]}" : rootId;
                    AddEdge(parent, sid, f.Module);
                }
            }
            if (layer is GraphLayerFilter.All or GraphLayerFilter.WebAndAuth)
            {
                foreach (var f in allFindings.Where(x => x.Module is "wellknown_oidc" or "js_secrets" or "cors" or "csp" or "api" or "wayback").Take(8))
                {
                    var sid = $"surf:{f.Module}:{f.Title}";
                    EnsureNode(sid, 3, GraphNodeKind.Surface, f.Title, f.Module, f.Severity, new List<ScanFinding> { f });
                    AddEdge(rootId, sid, f.Module);
                }
            }

            // Column 4: Exposure Chains & Highest-Risk Findings
            foreach (var c in allChains.Take(4))
            {
                var cid = $"chain:{c.Name}";
                EnsureNode(cid, 4, GraphNodeKind.Chain, c.Name, $"CHAIN · {c.Severity.ToString().ToUpper()}", c.Severity,
                    allFindings.Where(f => f.Severity >= Severity.Medium).Take(4).ToList());
                AddEdge(rootId, cid, "chain");
            }
            foreach (var f in allFindings.Where(x => x.Severity >= Severity.Medium).OrderByDescending(x => x.Severity).Take(8))
            {
                var fid = $"find:{f.Module}:{f.Title}";
                EnsureNode(fid, 4, GraphNodeKind.Finding, f.Title, f.Module, f.Severity, new List<ScanFinding> { f });
                var surfId = $"surf:{f.Module}:{f.Title}";
                AddEdge(nodes.ContainsKey(surfId) ? surfId : rootId, fid, f.Severity.ToString());
            }

            return new EntityGraph(nodes.Values.ToList(), edges);
        }
    }
}
