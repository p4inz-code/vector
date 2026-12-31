
namespace Vector
{
    public class Workspace
    {
        public string   Name       { get; set; } = string.Empty;
        public string   Target     { get; set; } = string.Empty;
        public string   CreatedAt  { get; set; } = DateTime.Now.ToString("o");
        public string   UpdatedAt  { get; set; } = DateTime.Now.ToString("o");
        public int      RiskScore  { get; set; }
        public List<ScanFinding> Findings { get; set; } = new();
    }

    public static class WorkspaceManager
    {
        private static readonly JsonSerializerOptions _opts = new() { WriteIndented = true };

        public static List<string> ListWorkspaces()
        {
            try
            {
                return Directory.GetFiles(AppSettings.WorkspacesDir, "*.json")
                                .Select(Path.GetFileNameWithoutExtension)
                                .Where(n => n is not null)
                                .Select(n => n!)
                                .OrderByDescending(n => n)
                                .ToList();
            }
            catch { return new(); }
        }

        public static void Save(Workspace ws)
        {
            Directory.CreateDirectory(AppSettings.WorkspacesDir);
            try
            {
                ws.UpdatedAt = DateTime.Now.ToString("o");
                var path = Path.Combine(AppSettings.WorkspacesDir, SanitizeName(ws.Name) + ".json");
                File.WriteAllText(path, JsonSerializer.Serialize(ws, _opts));
                ActivityLog.Add("WORKSPACE", ws.Target, $"Saved workspace: {ws.Name}");
            }
            catch (Exception ex) { ErrorSystem.Log($"WorkspaceManager.Save: {ex.Message}"); }
        }

        public static Workspace? Load(string name)
        {
            try
            {
                var path = Path.Combine(AppSettings.WorkspacesDir, SanitizeName(name) + ".json");
                if (!File.Exists(path)) return null;
                var json = File.ReadAllText(path);
                return JsonSerializer.Deserialize<Workspace>(json);
            }
            catch { return null; }
        }

        public static void Delete(string name)
        {
            try
            {
                var path = Path.Combine(AppSettings.WorkspacesDir, SanitizeName(name) + ".json");
                if (File.Exists(path)) File.Delete(path);
            }
            catch { }
        }

        private static string SanitizeName(string name)
        {
            var cleaned = string.Concat(name.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c)).Trim();
            if (string.IsNullOrEmpty(cleaned) || cleaned is "." or "..") return "workspace";
            return cleaned;
        }
    }
}
