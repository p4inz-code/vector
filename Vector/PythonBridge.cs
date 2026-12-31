
namespace Vector
{
    // ─── PythonBridge ─────────────────────────────────────────────────────────
    // Spawns engine/main.py as a child process.
    // Python writes newline-delimited JSON events to stdout.
    // We read them async and fire events for each module result.
    public class PythonBridge : IDisposable
    {
        private Process?           _proc;
        private CancellationTokenSource _cts = new();

        public event Action<ScanEvent>?  EventReceived;
        public event Action<string>?     RawLine;
        public event Action<int>?        Exited;

        // ── Find python executable ────────────────────────────────────────────
        private static string FindPython()
        {
            foreach (var candidate in new[] { "python", "python3", "py" })
            {
                try
                {
                    using var p = Process.Start(new ProcessStartInfo(candidate, "--version")
                    {
                        RedirectStandardOutput = true,
                        RedirectStandardError  = true,
                        UseShellExecute        = false,
                        CreateNoWindow         = true,
                    });
                    p?.WaitForExit(2000);
                    if (p?.ExitCode == 0) return candidate;
                }
                catch { }
            }
            return "python";
        }

        // ── Target validation ──────────────────────────────────────────────────
        public static bool IsValidTarget(string target)
        {
            if (string.IsNullOrWhiteSpace(target) || target.Length > 253) return false;
            if (target.StartsWith('-')) return false;
            foreach (char c in target)
            {
                if (char.IsWhiteSpace(c) || char.IsControl(c)) return false;
                if (!(char.IsLetterOrDigit(c) || c is '.' or '-' or ':' or '/')) return false;
            }
            return true;
        }

        // ── Start scan ────────────────────────────────────────────────────────
        public async Task StartAsync(string target, ScanOptions opts)
        {
            if (!IsValidTarget(target))
                throw new ArgumentException($"Invalid scan target: {target}");

            string python = FindPython();
            string engine = AppSettings.EnginePath;

            if (!File.Exists(engine))
                throw new FileNotFoundException($"Python engine not found at:\n{engine}\n\nMake sure the engine/ folder is in the same directory as Vector.exe.");

            _proc?.Dispose();
            _cts.Dispose();
            _cts = new CancellationTokenSource();

            var psi = new ProcessStartInfo(python)
            {
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                UseShellExecute        = false,
                CreateNoWindow         = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding  = Encoding.UTF8,
            };
            psi.ArgumentList.Add(engine);
            psi.ArgumentList.Add("--target");
            psi.ArgumentList.Add(target);
            psi.ArgumentList.Add("--depth");
            psi.ArgumentList.Add(opts.Depth.ToString());
            psi.ArgumentList.Add("--timeout");
            psi.ArgumentList.Add(opts.TimeoutSeconds.ToString());
            psi.ArgumentList.Add("--modules");
            psi.ArgumentList.Add(string.Join(",", opts.Modules));
            psi.ArgumentList.Add("--workers");
            psi.ArgumentList.Add(opts.Workers.ToString());
            if (!string.IsNullOrWhiteSpace(opts.UserAgent))
            {
                psi.ArgumentList.Add("--ua");
                psi.ArgumentList.Add(opts.UserAgent);
            }
            if (!opts.VerifyTls)
                psi.ArgumentList.Add("--no-verify-tls");
            if (!opts.FollowRedirects)
                psi.ArgumentList.Add("--no-redirects");
            if (opts.Jitter)
                psi.ArgumentList.Add("--jitter");
            if (!string.IsNullOrWhiteSpace(opts.CustomHeader))
            {
                psi.ArgumentList.Add("--header");
                psi.ArgumentList.Add(opts.CustomHeader.Trim());
            }
            if (!string.IsNullOrWhiteSpace(opts.WatchPattern))
            {
                psi.ArgumentList.Add("--watch");
                psi.ArgumentList.Add(opts.WatchPattern.Trim());
            }

            _proc = new Process
            {
                StartInfo           = psi,
                EnableRaisingEvents = true,
            };

            _proc.Exited += (_, _) => Exited?.Invoke(_proc.ExitCode);
            _proc.Start();

            ActivityLog.Add("SCAN", target, $"Engine started — depth {opts.Depth}");

            var token = _cts.Token;
            var stderrTask = Task.Run(async () =>
            {
                while (!_proc.StandardError.EndOfStream && !token.IsCancellationRequested)
                {
                    var errLine = await _proc.StandardError.ReadLineAsync(token);
                    if (string.IsNullOrWhiteSpace(errLine)) continue;
                    ErrorSystem.Log($"Python stderr: {errLine}");
                    RawLine?.Invoke($"[stderr] {errLine}");
                }
            }, token);

            var stdoutTask = Task.Run(async () =>
            {
                while (!_proc.StandardOutput.EndOfStream && !token.IsCancellationRequested)
                {
                    var line = await _proc.StandardOutput.ReadLineAsync(token);
                    if (line is null) break;
                    RawLine?.Invoke(line);
                    TryParseEvent(line);
                }
            }, token);

            await Task.WhenAll(stdoutTask, stderrTask);
        }

        private void TryParseEvent(string line)
        {
            if (!line.TrimStart().StartsWith('{')) return;
            try
            {
                var ev = JsonSerializer.Deserialize<ScanEvent>(line,
                    new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                if (ev is not null)
                    EventReceived?.Invoke(ev);
            }
            catch { }
        }

        public void Cancel()
        {
            _cts.Cancel();
            try { _proc?.Kill(entireProcessTree: true); } catch { }
        }

        public void Dispose()
        {
            Cancel();
            _proc?.Dispose();
            _cts.Dispose();
        }
    }

    // ── Scan event from Python ────────────────────────────────────────────────
    public class ScanEvent
    {
        public string   Module   { get; set; } = string.Empty;
        public string   Type     { get; set; } = string.Empty; // finding | status | done | error
        public string   Severity { get; set; } = "info";
        public string   Title      { get; set; } = string.Empty;
        public string   Detail     { get; set; } = string.Empty;
        public string   Evidence   { get; set; } = string.Empty;
        public string   Confidence { get; set; } = "Confirmed";
        public string   Fix        { get; set; } = string.Empty;
        public string   Status     { get; set; } = string.Empty;
        public int      Score      { get; set; } = 0;
        public int      Elapsed_Ms { get; set; } = 0;
        public int      Count      { get; set; } = 0;
        public string   Raw        { get; set; } = string.Empty;
    }

    public class ScanOptions
    {
        public int      Depth           { get; set; } = 1;
        public int      TimeoutSeconds  { get; set; } = 25;
        public int      Workers         { get; set; } = 16;
        public string   UserAgent       { get; set; } = $"Vector-OSINT/{Brand.Version}";
        public bool     VerifyTls       { get; set; } = true;
        public bool     FollowRedirects { get; set; } = true;
        public bool     Jitter          { get; set; } = false;
        public string   CustomHeader    { get; set; } = string.Empty;
        public string   WatchPattern    { get; set; } = string.Empty;
        public string[] Modules         { get; set; } = Array.Empty<string>(); // populated by ScanEngine
    }
}
