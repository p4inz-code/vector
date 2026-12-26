using System.Management;
using System.Security.Cryptography;

namespace Vector
{
    /// <summary>
    /// Generates a stable, unique hardware fingerprint from multiple system identifiers.
    /// Combines CPU, motherboard, BIOS, and volume serial for robustness.
    /// </summary>
    public static class MachineID
    {
        private static string? _cached;

        public static string Get()
        {
            if (_cached is not null) return _cached;

            try
            {
                var parts = new List<string>();

                Collect("SELECT ProcessorId FROM Win32_Processor",       "ProcessorId",  parts);
                Collect("SELECT SerialNumber FROM Win32_BaseBoard",      "SerialNumber", parts);
                Collect("SELECT SerialNumber FROM Win32_BIOS",           "SerialNumber", parts);
                Collect("SELECT VolumeSerialNumber FROM Win32_LogicalDisk WHERE DeviceID='C:'",
                                                                          "VolumeSerialNumber", parts);

                var raw = string.Join("|", parts.Where(p => !string.IsNullOrWhiteSpace(p)));
                if (string.IsNullOrWhiteSpace(raw)) raw = Environment.MachineName + Environment.UserName;

                var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw + "VEC-OBSIDIAN"));
                _cached  = Convert.ToHexString(hash)[..24].ToUpper();
            }
            catch
            {
                // Fallback: environment-based ID (less stable but always works)
                var fallback = Environment.MachineName + Environment.UserName + Environment.OSVersion;
                var hash     = SHA256.HashData(Encoding.UTF8.GetBytes(fallback));
                _cached      = "F-" + Convert.ToHexString(hash)[..22].ToUpper();
            }

            return _cached;
        }

        private static void Collect(string wql, string field, List<string> dest)
        {
            try
            {
                using var s = new ManagementObjectSearcher(wql);
                foreach (var o in s.Get())
                    dest.Add(o[field]?.ToString()?.Trim() ?? "");
            }
            catch { }
        }
    }
}
