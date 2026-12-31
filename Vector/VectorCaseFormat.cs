using System.Security.Cryptography;

namespace Vector
{
    /// <summary>
    /// Encrypted Vector Case container (.veccase).
    /// VECCASE2: [8B "VECCASE2"][16B salt][12B nonce][4B LE iters][16B GCM tag][AES-256-GCM ciphertext]
    /// Key derivation binds user password (PBKDF2-SHA512) + Vector app-bound secret via HKDF-SHA256,
    /// with full header authenticated as AES-GCM Associated Data (AAD).
    /// Retains read-only compatibility for legacy VECCASE1 files.
    /// </summary>
    public static class VectorCaseFormat
    {
        private static readonly byte[] MagicV1 = Encoding.ASCII.GetBytes("VECCASE1");
        private static readonly byte[] MagicV2 = Encoding.ASCII.GetBytes("VECCASE2");
        private static readonly byte[] AppPepper =
        {
            0x56, 0x45, 0x43, 0x2D, 0x50, 0x34, 0x49, 0x4E,
            0x5A, 0x2D, 0x4F, 0x42, 0x53, 0x49, 0x44, 0x49,
            0x41, 0x4E, 0x2D, 0x56, 0x32, 0x2D, 0x4B, 0x45,
            0x59, 0x2D, 0x39, 0x46, 0x33, 0x41, 0x37, 0x43
        };
        private const int IterationsV1 = 100_000;
        private const int IterationsV2 = 310_000;

        private static byte[] DeriveAppBoundKey(string password, byte[] salt, int iterations)
        {
            var userKey = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA512, 32);
            var appCtx  = Encoding.UTF8.GetBytes($"{Brand.Name}|{Brand.Codename}|{Brand.Author}");
            var appMix  = HMACSHA256.HashData(AppPepper, Combine(salt, appCtx));
            var ikm     = Combine(userKey, appMix);
            try
            {
                return HKDF.DeriveKey(
                    HashAlgorithmName.SHA256,
                    ikm,
                    outputLength: 32,
                    salt: salt,
                    info: Encoding.ASCII.GetBytes("VECTOR-VECCASE2-APP-BOUND-AES256GCM"));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(userKey);
                CryptographicOperations.ZeroMemory(appMix);
                CryptographicOperations.ZeroMemory(ikm);
            }
        }

        private static byte[] Combine(byte[] a, byte[] b)
        {
            var res = new byte[a.Length + b.Length];
            Buffer.BlockCopy(a, 0, res, 0, a.Length);
            Buffer.BlockCopy(b, 0, res, a.Length, b.Length);
            return res;
        }

        public static void SaveEncrypted(Workspace ws, string password, string outputPath)
        {
            if (string.IsNullOrEmpty(password))
                throw new ArgumentException("Password is required to encrypt a .veccase file.");

            var json  = JsonSerializer.Serialize(ws, new JsonSerializerOptions { WriteIndented = true });
            var plain = Encoding.UTF8.GetBytes(json);

            var salt   = RandomNumberGenerator.GetBytes(16);
            var nonce  = RandomNumberGenerator.GetBytes(12);
            var iters  = BitConverter.GetBytes(IterationsV2);
            var aad    = new byte[8 + 16 + 12 + 4];
            Buffer.BlockCopy(MagicV2, 0, aad, 0, 8);
            Buffer.BlockCopy(salt,    0, aad, 8, 16);
            Buffer.BlockCopy(nonce,   0, aad, 24, 12);
            Buffer.BlockCopy(iters,   0, aad, 36, 4);

            var key    = DeriveAppBoundKey(password, salt, IterationsV2);
            var cipher = new byte[plain.Length];
            var tag    = new byte[16];
            try
            {
                using (var aes = new AesGcm(key, 16))
                    aes.Encrypt(nonce, plain, cipher, tag, aad);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(plain);
            }

            using var fs = File.Create(outputPath);
            fs.Write(aad);
            fs.Write(tag);
            fs.Write(cipher);
            ActivityLog.Add("EXPORT", ws.Target, $"Encrypted .veccase (VECCASE2) saved: {outputPath}");
        }

        public static Workspace LoadEncrypted(string inputPath, string password)
        {
            var blob = File.ReadAllBytes(inputPath);
            if (blob.Length < 8 + 16 + 12 + 16)
                throw new InvalidDataException("Invalid .veccase file.");

            if (blob.AsSpan(0, 8).SequenceEqual(MagicV2))
            {
                if (blob.Length < 40 + 16)
                    throw new InvalidDataException("Corrupted VECCASE2 file.");
                var aad    = blob[..40];
                var salt   = blob[8..24];
                var nonce  = blob[24..36];
                var iters  = BitConverter.ToInt32(blob, 36);
                if (iters < 100_000 || iters > 2_000_000)
                    throw new InvalidDataException("Invalid KDF iteration count.");
                var tag    = blob[40..56];
                var cipher = blob[56..];
                var plain  = new byte[cipher.Length];
                var key    = DeriveAppBoundKey(password, salt, iters);
                try
                {
                    using (var aes = new AesGcm(key, 16))
                        aes.Decrypt(nonce, cipher, tag, plain, aad);
                    var json = Encoding.UTF8.GetString(plain);
                    return JsonSerializer.Deserialize<Workspace>(json)
                        ?? throw new InvalidDataException("Empty .veccase payload.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key);
                    CryptographicOperations.ZeroMemory(plain);
                }
            }

            if (blob.AsSpan(0, 8).SequenceEqual(MagicV1))
            {
                var salt   = blob[8..24];
                var nonce  = blob[24..36];
                var tag    = blob[36..52];
                var cipher = blob[52..];
                var plain  = new byte[cipher.Length];
                var key    = Rfc2898DeriveBytes.Pbkdf2(password, salt, IterationsV1, HashAlgorithmName.SHA256, 32);
                try
                {
                    using (var aes = new AesGcm(key, 16))
                        aes.Decrypt(nonce, cipher, tag, plain);
                    var json = Encoding.UTF8.GetString(plain);
                    return JsonSerializer.Deserialize<Workspace>(json)
                        ?? throw new InvalidDataException("Empty .veccase payload.");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(key);
                    CryptographicOperations.ZeroMemory(plain);
                }
            }

            throw new InvalidDataException("Unrecognized .veccase header (requires Vector OSINT).");
        }
    }
}
