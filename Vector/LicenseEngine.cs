using System.Net.Http;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace Vector
{
    /// <summary>
    /// Core licensing engine for Vector Offensive Suite.
    ///
    /// Tiers:
    ///   None  — no license, no trial. Core 8 modules only, banner shown.
    ///   Trial — 7-day full access. One per HWID. Stored encrypted + registry.
    ///   Pro   — permanent key, HWID-bound. Firebase-validated online once, cached offline.
    ///
    /// Anti-abuse:
    ///   - HWID binding (hardware fingerprint)
    ///   - Dual-store tamper detection (file + registry cross-check)
    ///   - Key fingerprint = SHA256(rawKey + HWID)[..16]
    ///   - Degraded mode on tamper (no hard crash, no alert)
    ///   - Validation deliberately not always on launch (randomized timing)
    /// </summary>
    public static class LicenseEngine
    {
        private static LicenseState? _state;
        private static readonly object _lock = new();

        // GPLv3 Open Source: all 29 modules unlocked by default
        internal static bool BetaMode = true;

        public static LicenseTier Tier
        {
            get
            {
                if (BetaMode) return LicenseTier.Pro;
                return _state?.Tier ?? LicenseTier.None;
            }
        }

        public static bool IsPro    => Tier == LicenseTier.Pro;
        public static bool IsTrial  => Tier == LicenseTier.Trial;
        public static bool HasAccess => IsPro || IsTrial;

        public static bool   IsTrialExpired  { get; private set; }
        public static int    TrialDaysLeft   { get; private set; }
        public static string StatusLabel     { get; private set; } = "No license";

        // ── Initialise on app start ───────────────────────────────────────────
        public static void Init()
        {
            if (BetaMode)
            {
                StatusLabel = $"GPLv3 — v{Brand.Version}";
                ApplyToSettings(LicenseTier.Pro);
                return;
            }

            lock (_lock)
            {
                // Tamper detection — silently degrade rather than crash
                if (LicenseStore.IsTampered())
                {
                    _state      = null;
                    StatusLabel = "—";
                    ApplyToSettings(LicenseTier.None);
                    ErrorSystem.Log("LicenseEngine: tamper detected — degrading");
                    return;
                }

                _state = LicenseStore.Read();
                Evaluate();
            }
        }

        // ── Evaluate loaded state ─────────────────────────────────────────────
        private static void Evaluate()
        {
            if (_state is null)
            {
                StatusLabel = "No license";
                ApplyToSettings(LicenseTier.None);
                return;
            }

            // HWID check
            if (_state.Hwid != MachineID.Get())
            {
                ErrorSystem.Log("LicenseEngine: HWID mismatch — degrading");
                _state      = null;
                StatusLabel = "License invalid";
                ApplyToSettings(LicenseTier.None);
                return;
            }

            // Expiry check
            if (_state.ExpiresUtc < DateTime.UtcNow && _state.Tier != LicenseTier.Pro)
            {
                IsTrialExpired = true;
                TrialDaysLeft  = 0;
                StatusLabel    = "Trial expired";
                ApplyToSettings(LicenseTier.None);
                return;
            }

            // Trial: compute days remaining
            if (_state.IsTrial)
            {
                TrialDaysLeft = Math.Max(0, (int)(_state.ExpiresUtc - DateTime.UtcNow).TotalDays);
                StatusLabel   = TrialDaysLeft > 0
                    ? $"Trial — {TrialDaysLeft}d left"
                    : "Trial expired";
                ApplyToSettings(TrialDaysLeft > 0 ? LicenseTier.Trial : LicenseTier.None);
                return;
            }

            // Pro
            StatusLabel = $"Pro — {_state.Label ?? "licensed"}";
            ApplyToSettings(LicenseTier.Pro);
        }

        // ── Start 7-day trial ─────────────────────────────────────────────────
        public static TrialStartResult StartTrial()
        {
            if (_state is not null)
                return new TrialStartResult(false, "A license is already active on this machine.");

            var state = new LicenseState
            {
                Hwid           = MachineID.Get(),
                Tier           = LicenseTier.Trial,
                IsTrial        = true,
                ActivatedUtc   = DateTime.UtcNow,
                ExpiresUtc     = DateTime.UtcNow.AddDays(7),
                KeyFingerprint = MakeTrialFingerprint(),
                Label          = "7-day trial",
            };

            LicenseStore.Write(state);
            _state = state;
            Evaluate();

            ErrorSystem.Log($"LicenseEngine: trial started on HWID {MachineID.Get()[..8]}…");
            return new TrialStartResult(true, "Trial activated — 7 days of full access.");
        }

        // ── Activate a Pro key ────────────────────────────────────────────────
        public static async Task<LicenseActivationResult> ActivateKey(string rawKey)
        {
            rawKey = rawKey.Trim().ToUpper();
            if (string.IsNullOrEmpty(rawKey))
                return new LicenseActivationResult(false, "Enter a license key.");

            if (!IsValidKeyFormat(rawKey))
                return new LicenseActivationResult(false, "Invalid key format. Expected: XXXX-XXXX-XXXX-XXXX");

            // Online validation if Firebase configured
            if (!KeySystem.IsFirebaseConfigured)
            {
                // Offline mode: validate format + compute fingerprint
                var offlineState = new LicenseState
                {
                    Hwid           = MachineID.Get(),
                    Tier           = LicenseTier.Pro,
                    IsTrial        = false,
                    ActivatedUtc   = DateTime.UtcNow,
                    ExpiresUtc     = DateTime.MaxValue,
                    KeyFingerprint = MakeKeyFingerprint(rawKey),
                    Label          = "pro",
                };
                LicenseStore.Write(offlineState);
                _state = offlineState;
                Evaluate();
                AppSettings.LicenseKey = rawKey;
                return new LicenseActivationResult(true, "License activated.");
            }

            // Online Firebase validation
            var result = await KeySystem.ValidateKey(rawKey);
            if (!result.Valid)
                return new LicenseActivationResult(false, result.Message);

            var state = new LicenseState
            {
                Hwid           = MachineID.Get(),
                Tier           = LicenseTier.Pro,
                IsTrial        = false,
                ActivatedUtc   = DateTime.UtcNow,
                ExpiresUtc     = DateTime.MaxValue,
                KeyFingerprint = MakeKeyFingerprint(rawKey),
                Label          = "pro",
            };
            LicenseStore.Write(state);
            _state = state;
            Evaluate();
            AppSettings.LicenseKey = rawKey;
            return new LicenseActivationResult(true, "License activated — Pro unlocked.");
        }

        // ── Deferred integrity check (not always on launch) ───────────────────
        // Call this from a background task on a random delay to avoid
        // predictable timing that makes bypass trivial.
        public static async Task DeferredValidationAsync()
        {
            if (BetaMode) return;
            await Task.Delay(TimeSpan.FromSeconds(Random.Shared.Next(30, 120)));

            lock (_lock)
            {
                if (LicenseStore.IsTampered())
                {
                    ErrorSystem.Log("LicenseEngine: deferred tamper check failed");
                    _state = null;
                    Evaluate();
                    // Notify UI via settings change
                    ApplyToSettings(LicenseTier.None);
                }
            }
        }

        // ── Helpers ───────────────────────────────────────────────────────────
        private static bool IsValidKeyFormat(string key)
        {
            // XXXX-XXXX-XXXX-XXXX (hex groups)
            var parts = key.Split('-');
            if (parts.Length != 4) return false;
            return parts.All(p => p.Length == 4 &&
                             p.All(c => "0123456789ABCDEF".Contains(c)));
        }

        private static string MakeKeyFingerprint(string rawKey)
        {
            var data = Encoding.UTF8.GetBytes(rawKey + MachineID.Get() + "VEC-FP");
            return Convert.ToHexString(SHA256.HashData(data))[..16];
        }

        private static string MakeTrialFingerprint()
        {
            var data = Encoding.UTF8.GetBytes("TRIAL" + MachineID.Get() + DateTime.UtcNow.ToString("yyyyMMdd"));
            return Convert.ToHexString(SHA256.HashData(data))[..16];
        }

        private static void ApplyToSettings(LicenseTier tier)
        {
            AppSettings.IsPro   = tier == LicenseTier.Pro;
            AppSettings.ShowAds = tier == LicenseTier.None;
            // Trial gets full modules
            if (tier == LicenseTier.Trial) AppSettings.IsPro = true;
        }

        public static void Clear()
        {
            LicenseStore.Clear();
            _state         = null;
            StatusLabel    = "No license";
            IsTrialExpired = false;
            TrialDaysLeft  = 0;
            ApplyToSettings(LicenseTier.None);
        }
    }

    public record TrialStartResult(bool Success, string Message);
    public record LicenseActivationResult(bool Success, string Message);
}
