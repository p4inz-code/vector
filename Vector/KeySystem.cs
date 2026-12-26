using System.Net.Http;

namespace Vector
{
    /// <summary>
    /// Firebase online key validation layer.
    /// Used by LicenseEngine when Firebase is configured.
    /// Set FIREBASE_URL + DB_SECRET to enable, then flip BetaMode in LicenseEngine.
    /// </summary>
    public static class KeySystem
    {
        private const string FIREBASE_URL = ""; // set after beta: https://YOUR_PROJECT.firebaseio.com
        private const string DB_SECRET    = ""; // set after beta

        public static bool IsFirebaseConfigured =>
            !string.IsNullOrEmpty(FIREBASE_URL) && !string.IsNullOrEmpty(DB_SECRET);

        private static readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(8) };

        public static Task<KeyValidationResult> ValidateKey(string key)
        {
            if (LicenseEngine.BetaMode)
                return Task.FromResult(new KeyValidationResult(true, "GPLv3 Open Source — full access.", KeyTier.Pro));

            return ValidateKeyOnlineAsync(key);
        }

        private static async Task<KeyValidationResult> ValidateKeyOnlineAsync(string key)
        {

            if (!IsFirebaseConfigured)
                return new KeyValidationResult(true, "Offline mode — key accepted.", KeyTier.Pro);

            try
            {
                var url = $"{FIREBASE_URL}/keys/{Uri.EscapeDataString(key)}.json?auth={DB_SECRET}";
                var response = await _http.GetStringAsync(url);

                if (response is null or "null")
                    return new KeyValidationResult(false, "Key not found.", KeyTier.Free);

                using var doc  = System.Text.Json.JsonDocument.Parse(response);
                var root       = doc.RootElement;
                bool active    = root.TryGetProperty("active", out var a) && a.GetBoolean();

                if (!active)
                    return new KeyValidationResult(false, "Key is inactive or revoked.", KeyTier.Free);

                // HWID binding
                string stored = root.TryGetProperty("machineId", out var m) ? m.GetString() ?? "" : "";
                string mine   = MachineID.Get();

                if (string.IsNullOrEmpty(stored))
                    await ClaimKey(key, mine);
                else if (!string.Equals(stored, mine, StringComparison.OrdinalIgnoreCase))
                    return new KeyValidationResult(false, "Key is bound to a different machine.", KeyTier.Free);

                return new KeyValidationResult(true, "Pro license verified.", KeyTier.Pro);
            }
            catch (Exception ex)
            {
                ErrorSystem.Log($"KeySystem.ValidateKey: {ex.Message}");
                return new KeyValidationResult(false, "Could not reach license server.", KeyTier.Free);
            }
        }

        private static async Task ClaimKey(string key, string machineId)
        {
            try
            {
                var patch   = System.Text.Json.JsonSerializer.Serialize(new
                {
                    machineId,
                    activatedAt = DateTime.UtcNow.ToString("o")
                });
                var url     = $"{FIREBASE_URL}/keys/{Uri.EscapeDataString(key)}.json?auth={DB_SECRET}";
                var content = new StringContent(patch, Encoding.UTF8, "application/json");
                await _http.PatchAsync(url, content);
            }
            catch { }
        }

        // Kept for AppSettings compatibility
        public static void ApplyTier(KeyTier tier)
        {
            AppSettings.IsPro   = tier == KeyTier.Pro;
            AppSettings.ShowAds = tier != KeyTier.Pro;
        }
    }

    public record KeyValidationResult(bool Valid, string Message, KeyTier Tier);
    public enum KeyTier { Free, Pro }
}
