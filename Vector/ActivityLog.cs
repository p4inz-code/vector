namespace Vector
{
    public record ActivityEntry(DateTime Time, string Type, string Target, string Detail);

    public static class ActivityLog
    {
        private static readonly List<ActivityEntry> _entries = new();
        private static readonly object _lock = new();
        private static string _logFile = string.Empty;

        public static event Action<ActivityEntry>? EntryAdded;

        public static void Init()
        {
            _logFile = Path.Combine(AppSettings.LogsDir, $"activity_{DateTime.Now:yyyyMMdd}.log");
            Directory.CreateDirectory(AppSettings.LogsDir);
        }

        public static void Add(string type, string target, string detail)
        {
            var entry = new ActivityEntry(DateTime.Now, type, target, detail);
            lock (_lock)
            {
                _entries.Add(entry);
                try { File.AppendAllText(_logFile, $"[{entry.Time:HH:mm:ss}] [{type}] {target} — {detail}\n"); }
                catch { }
            }
            Application.Current?.Dispatcher.BeginInvoke(() => EntryAdded?.Invoke(entry));
        }

        public static IReadOnlyList<ActivityEntry> GetAll()
        {
            lock (_lock) return _entries.ToList();
        }

        public static void Clear()
        {
            lock (_lock) _entries.Clear();
        }
    }
}
