namespace Vector
{
    public enum DriftKind { New, Resolved, Persistent }

    public sealed record DriftItem(DriftKind Kind, ScanFinding Finding);

    public sealed record ScanDiffResult(
        int NewCount,
        int ResolvedCount,
        int PersistentCount,
        int RiskDelta,
        List<DriftItem> Items);

    /// <summary>
    /// Deterministic attack-surface drift analyzer comparing current vs. previous scan findings.
    /// </summary>
    public static class ScanDiff
    {
        private static string Key(ScanFinding f)
            => $"{f.Module.Trim().ToLowerInvariant()}|{f.Severity}|{f.Title.Trim()}";

        public static ScanDiffResult Compare(
            IEnumerable<ScanFinding> previous,
            int previousRisk,
            IEnumerable<ScanFinding> current,
            int currentRisk)
        {
            var prevList = previous.ToList();
            var currList = current.ToList();

            var prevMap = new Dictionary<string, ScanFinding>(StringComparer.Ordinal);
            foreach (var f in prevList)
                prevMap.TryAdd(Key(f), f);

            var currMap = new Dictionary<string, ScanFinding>(StringComparer.Ordinal);
            foreach (var f in currList)
                currMap.TryAdd(Key(f), f);

            var items = new List<DriftItem>();
            int newCount = 0, resolvedCount = 0, persistentCount = 0;

            foreach (var (k, f) in currMap)
            {
                if (prevMap.ContainsKey(k))
                {
                    persistentCount++;
                    items.Add(new DriftItem(DriftKind.Persistent, f));
                }
                else
                {
                    newCount++;
                    items.Add(new DriftItem(DriftKind.New, f));
                }
            }

            foreach (var (k, f) in prevMap)
            {
                if (!currMap.ContainsKey(k))
                {
                    resolvedCount++;
                    items.Add(new DriftItem(DriftKind.Resolved, f));
                }
            }

            return new ScanDiffResult(
                newCount,
                resolvedCount,
                persistentCount,
                currentRisk - previousRisk,
                items);
        }
    }
}
