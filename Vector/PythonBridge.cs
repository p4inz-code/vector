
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
                    var p = Process.Start(new ProcessStartInfo(candidate, "--version")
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
            psi.ArgumentList.Add("--modules");
            psi.ArgumentList.Add(string.Join(",", opts.Modules));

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
        public string   Title    { get; set; } = string.Empty;
        public string   Detail   { get; set; } = string.Empty;
        public string   Fix      { get; set; } = string.Empty;
        public string   Status   { get; set; } = string.Empty;
        public int      Score    { get; set; } = 0;
        public string   Raw      { get; set; } = string.Empty;
    }

    public class ScanOptions
    {
        public int      Depth   { get; set; } = 1;
        public string[] Modules { get; set; } = Array.Empty<string>(); // populated by ScanEngine
    }
}
