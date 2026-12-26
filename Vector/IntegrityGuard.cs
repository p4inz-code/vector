using System.Security.Cryptography;

namespace Vector
{
    /// <summary>
    /// Basic integrity guard — stores a hash of the running executable at first launch
    /// and checks it on subsequent runs. Detects simple binary patching.
    ///
    /// Note: This is a deterrent layer, not cryptographic security.
    /// It raises the bar against casual modification, not determined reverse engineers.
    /// Combine with code obfuscation (e.g. ConfuserEx/Obfuscar post-build) for real protection.
    /// </summary>
    public static class IntegrityGuard
    {
        private static readonly string HashPath =
            Path.Combine(AppSettings.DataDir, ".vec_int");

        private const string Salt = "VEC-INTEGRITY-SALT-7F2A";

        // ── Record hash of current exe (call on first clean run) ──────────────
        public static void RecordHash()
        {
            try
            {
                var exePath = Environment.ProcessPath;
                if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath)) return;

                using var sha = SHA256.Create();
                using var fs  = File.OpenRead(exePath);
                var hash = sha.ComputeHash(fs);

                // Mix with salt so naive hash comparison tools don't trivially find it
                var salted   = SHA256.HashData(Encoding.UTF8.GetBytes(Convert.ToHexString(hash) + Salt));
                var blob     = Convert.ToBase64String(salted);

                Directory.CreateDirectory(AppSettings.DataDir);
                File.WriteAllText(HashPath, blob);
                File.SetAttributes(HashPath, FileAttributes.Hidden);
            }
            catch { }
        }

        // ── Check integrity on subsequent runs ────────────────────────────────
        /// <returns>true = OK, false = mismatch detected</returns>
        public static bool Check()
        {
            try
            {
                if (!File.Exists(HashPath)) return true; // first run, nothing to compare

                var stored = File.ReadAllText(HashPath).Trim();

                var exePath = Environment.ProcessPath;
                if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath)) return true;

                using var sha = SHA256.Create();
                using var fs  = File.OpenRead(exePath);
                var hash   = sha.ComputeHash(fs);
                var salted = SHA256.HashData(Encoding.UTF8.GetBytes(Convert.ToHexString(hash) + Salt));
                var current = Convert.ToBase64String(salted);

                return current == stored;
            }
            catch { return true; } // on error, allow — don't block on check failure
        }

        // ── Wipe stored hash (call on legit update) ───────────────────────────
        public static void Reset()
        {
            try { if (File.Exists(HashPath)) File.Delete(HashPath); } catch { }
        }
    }
}
