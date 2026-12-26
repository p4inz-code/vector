using System.Net.Http;

namespace Vector
{
    public static class UpdateService
    {
        private static readonly HttpClient _http = new()
        {
            Timeout                          = TimeSpan.FromSeconds(6),
            DefaultRequestHeaders            = { { "User-Agent", $"{Brand.Name}/{Brand.Version}" } }
        };

        private const string API =
            $"https://api.github.com/repos/{Brand.GitHubRepo}/releases/latest";

        public static async Task<UpdateInfo?> CheckAsync()
        {
            try
            {
                var json = await _http.GetStringAsync(API);
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;

                var tag      = root.GetProperty("tag_name").GetString() ?? "";
                var url      = root.GetProperty("html_url").GetString()  ?? "";
                var body     = root.TryGetProperty("body", out var b) ? b.GetString() ?? "" : "";
                var latest   = tag.TrimStart('v');

                if (IsNewer(latest, Brand.Version))
                    return new UpdateInfo(latest, url, body);
            }
            catch { }
            return null;
        }

        private static bool IsNewer(string remote, string local)
        {
            return Version.TryParse(remote, out var r)
                && Version.TryParse(local,  out var l)
                && r > l;
        }
    }

    public record UpdateInfo(string Version, string Url, string Notes);
}
