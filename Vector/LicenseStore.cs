using System.Security.Cryptography;
using Microsoft.Win32;

namespace Vector
{
    /// <summary>
    /// Persists license state in two places:
    /// 1. Encrypted JSON file in AppData
    /// 2. Registry backup for tamper detection
    /// </summary>
    internal static class LicenseStore
    {
        private static readonly string StorePath =
            Path.Combine(AppSettings.DataDir, ".vec_lic");

        // Derived from HWID — different on every machine
        private static byte[] DeriveKey()
        {
            var raw = Encoding.UTF8.GetBytes(MachineID.Get() + "VEC-KEY-SALT-0x4A");
            return SHA256.HashData(raw);
        }

        // ── Write ─────────────────────────────────────────────────────────────
        public static void Write(LicenseState state)
        {
            try
            {
                var json  = System.Text.Json.JsonSerializer.Serialize(state);
                var plain = Encoding.UTF8.GetBytes(json);
                var key   = DeriveKey();

                // AES-256-GCM encryption
                using var aes   = new AesGcm(key, 16);
                var nonce        = RandomNumberGenerator.GetBytes(12);
                var cipher       = new byte[plain.Length];
                var tag          = new byte[16];
                aes.Encrypt(nonce, plain, cipher, tag);

                // Layout: [4 magic] [12 nonce] [16 tag] [cipher]
                var blob = new byte[4 + 12 + 16 + cipher.Length];
                Buffer.BlockCopy(new byte[] { 0x56, 0x45, 0x43, 0x01 }, 0, blob, 0,  4);
                Buffer.BlockCopy(nonce,  0, blob, 4,  12);
                Buffer.BlockCopy(tag,    0, blob, 16, 16);
                Buffer.BlockCopy(cipher, 0, blob, 32, cipher.Length);

                Directory.CreateDirectory(AppSettings.DataDir);
                File.WriteAllBytes(StorePath, blob);
                File.SetAttributes(StorePath, FileAttributes.Hidden);

                // Registry backup (tamper reference)
                WriteRegistry(state);
            }
            catch { }
        }

        // ── Read ──────────────────────────────────────────────────────────────
        public static LicenseState? Read()
        {
            try
            {
                if (!File.Exists(StorePath)) return null;

                var blob = File.ReadAllBytes(StorePath);
                if (blob.Length < 32) return null;

                // Check magic
                if (blob[0] != 0x56 || blob[1] != 0x45 || blob[2] != 0x43 || blob[3] != 0x01)
                    return null;

                var key    = DeriveKey();
                var nonce  = blob[4..16];
                var tag    = blob[16..32];
                var cipher = blob[32..];
                var plain  = new byte[cipher.Length];

                using var aes = new AesGcm(key, 16);
                aes.Decrypt(nonce, cipher, tag, plain);

                var json  = Encoding.UTF8.GetString(plain);
                return System.Text.Json.JsonSerializer.Deserialize<LicenseState>(json);
            }
            catch
            {
                return null;
            }
        }

        // ── Tamper check: compare file vs registry ────────────────────────────
        public static bool IsTampered()
        {
            try
            {
                var fromFile = Read();
                var fromReg  = ReadRegistry();
                if (fromFile is null && fromReg is null) return false;
                if (fromFile is null || fromReg is null) return true;

                // Key fingerprints must match
                return fromFile.KeyFingerprint != fromReg.KeyFingerprint
                    || fromFile.Hwid           != fromReg.Hwid;
            }
            catch { return false; }
        }

        // ── Clear both stores ─────────────────────────────────────────────────
        public static void Clear()
        {
            try { if (File.Exists(StorePath)) File.Delete(StorePath); } catch { }
            ClearRegistry();
        }

        // ── Registry helpers ──────────────────────────────────────────────────
        private const string RegKey = @"SOFTWARE\ObsidianLabs\Vector";

        private static void WriteRegistry(LicenseState s)
        {
            try
            {
                using var key = Registry.CurrentUser.CreateSubKey(RegKey);
                key?.SetValue("fp",   s.KeyFingerprint ?? "", RegistryValueKind.String);
                key?.SetValue("hw",   s.Hwid ?? "",           RegistryValueKind.String);
                key?.SetValue("tier", s.Tier.ToString(),      RegistryValueKind.String);
                key?.SetValue("exp",  s.ExpiresUtc.Ticks.ToString(), RegistryValueKind.String);
            }
            catch { }
        }

        private static LicenseState? ReadRegistry()
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(RegKey);
                if (key is null) return null;
                return new LicenseState
                {
                    KeyFingerprint = key.GetValue("fp")?.ToString() ?? "",
                    Hwid           = key.GetValue("hw")?.ToString() ?? "",
                    Tier           = Enum.TryParse<LicenseTier>(key.GetValue("tier")?.ToString(), out var t)
                                         ? t : LicenseTier.None,
                    ExpiresUtc     = long.TryParse(key.GetValue("exp")?.ToString(), out var ticks)
                                         ? new DateTime(ticks, DateTimeKind.Utc) : DateTime.MinValue,
                };
            }
            catch { return null; }
        }

        private static void ClearRegistry()
        {
            try { Registry.CurrentUser.DeleteSubKey(RegKey, throwOnMissingSubKey: false); }
            catch { }
        }
    }

    public class LicenseState
    {
        public string?     KeyFingerprint { get; set; }
        public string?     Hwid           { get; set; }
        public LicenseTier Tier           { get; set; } = LicenseTier.None;
        public DateTime    ActivatedUtc   { get; set; } = DateTime.UtcNow;
        public DateTime    ExpiresUtc     { get; set; } = DateTime.MaxValue;
        public bool        IsTrial        { get; set; } = false;
        public string?     Label          { get; set; }
    }

    public enum LicenseTier { None, Trial, Pro }
}
