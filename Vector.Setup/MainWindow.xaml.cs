using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace Vector.Setup
{
    public partial class MainWindow : Window
    {
        private static readonly string InstallDir =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "Vector");

        private static readonly string SetupVersion = ResolveSetupVersion();

        private static string ResolveSetupVersion()
        {
            var v = typeof(MainWindow).Assembly.GetName().Version;
            return v is null ? "2.0.0" : $"{v.Major}.{v.Minor}.{Math.Max(0, v.Build)}";
        }

        private static readonly HttpClient Http = new()
        {
            Timeout = TimeSpan.FromSeconds(8),
            DefaultRequestHeaders = { { "User-Agent", $"VectorSetup/{SetupVersion}" } }
        };

        public MainWindow()
        {
            InitializeComponent();
            TxtInstallDir.Text = InstallDir;
            Loaded += (_, _) => RunDoctorChecks();
        }

        private void OnDrag(object sender, MouseButtonEventArgs e)
        {
            if (e.ChangedButton == MouseButton.Left) DragMove();
        }

        private void OnClose(object sender, RoutedEventArgs e) => Close();

        private void OnTabClick(object sender, RoutedEventArgs e)
        {
            if (sender is not Button b || b.Tag is not string tag) return;
            PanelInstall.Visibility = tag == "install" ? Visibility.Visible : Visibility.Collapsed;
            PanelDoctor.Visibility  = tag == "doctor"  ? Visibility.Visible : Visibility.Collapsed;
            PanelUpdates.Visibility = tag == "updates" ? Visibility.Visible : Visibility.Collapsed;

            var activeBg = (Brush)Application.Current.Resources["BgHover"];
            var pri      = (Brush)Application.Current.Resources["TextPrimary"];
            var sec      = (Brush)Application.Current.Resources["TextSecondary"];

            TabInstall.Background = tag == "install" ? activeBg : Brushes.Transparent;
            TabInstall.Foreground = tag == "install" ? pri : sec;
            TabDoctor.Background  = tag == "doctor"  ? activeBg : Brushes.Transparent;
            TabDoctor.Foreground  = tag == "doctor"  ? pri : sec;
            TabUpdates.Background = tag == "updates" ? activeBg : Brushes.Transparent;
            TabUpdates.Foreground = tag == "updates" ? pri : sec;
        }

        private void Log(string msg)
            => TxtInstallLog.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}");

        private async void OnInstall(object sender, RoutedEventArgs e)
        {
            BtnInstall.IsEnabled = false;
            TxtInstallLog.Clear();
            Log($"Installing Vector OSINT to {InstallDir}...");

            await Task.Run(() =>
            {
                var sourceDir = AppDomain.CurrentDomain.BaseDirectory;
                var payload   = Path.Combine(sourceDir, "payload");
                var copyFrom  = Directory.Exists(payload) ? payload : sourceDir;

                Directory.CreateDirectory(InstallDir);
                foreach (var file in Directory.GetFiles(copyFrom, "*", SearchOption.AllDirectories))
                {
                    var rel  = Path.GetRelativePath(copyFrom, file);
                    if (rel.StartsWith("VectorSetup", StringComparison.OrdinalIgnoreCase)) continue;
                    var dest = Path.Combine(InstallDir, rel);
                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                    File.Copy(file, dest, overwrite: true);
                }
            });

            CreateShortcut();
            Log("Files copied and Start Menu shortcut created.");
            Log("Installation complete.");
            BtnInstall.IsEnabled = true;
        }

        private void OnUninstall(object sender, RoutedEventArgs e)
        {
            TxtInstallLog.Clear();
            try
            {
                if (Directory.Exists(InstallDir))
                    Directory.Delete(InstallDir, recursive: true);

                var lnk = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                    "Vector OSINT.lnk");
                if (File.Exists(lnk)) File.Delete(lnk);

                Log("Vector OSINT uninstalled cleanly. User data in %LOCALAPPDATA%\\Vector was preserved.");
            }
            catch (Exception ex)
            {
                Log($"Uninstall error: {ex.Message}");
            }
        }

        private static void CreateShortcut()
        {
            try
            {
                var exe = Path.Combine(InstallDir, "Vector.exe");
                if (!File.Exists(exe)) return;
                var lnk = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.Programs),
                    "Vector OSINT.lnk");
                var ps = $"$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut('{lnk}'); $s.TargetPath = '{exe}'; $s.WorkingDirectory = '{InstallDir}'; $s.Save()";
                using var p = Process.Start(new ProcessStartInfo("powershell", $"-NoProfile -Command \"{ps}\"")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false,
                });
                p?.WaitForExit(3000);
            }
            catch { }
        }

        private void OnRunDoctor(object sender, RoutedEventArgs e) => RunDoctorChecks();

        private void RunDoctorChecks()
        {
            var teal   = (Brush)Application.Current.Resources["Teal"];
            var warn   = (Brush)Application.Current.Resources["Warn"];
            var danger = (Brush)Application.Current.Resources["Danger"];

            var checks = new List<DoctorItem>
            {
                CheckCmd(".NET 8+ Runtime", "dotnet", "--version", teal, danger, required: true),
                CheckCmd("Python 3.10+", "python", "--version", teal, danger, required: true),
                CheckCmd("Python Package: requests", "python", "-c \"import requests; print(requests.__version__)\"", teal, danger, required: true),
                CheckCmd("Python Package: python-whois", "python", "-c \"import whois; print('ok')\"", teal, warn, required: false),
                CheckCmd("Optional CLI: nmap", "nmap", "--version", teal, warn, required: false),
                CheckCmd("Optional CLI: whois", "whois", "--version", teal, warn, required: false),
                CheckDataDir(teal, danger),
            };
            DoctorList.ItemsSource = checks;
        }

        private static DoctorItem CheckCmd(string name, string exe, string args, Brush ok, Brush fail, bool required)
        {
            try
            {
                using var p = Process.Start(new ProcessStartInfo(exe, args)
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError  = true,
                    UseShellExecute        = false,
                    CreateNoWindow         = true,
                });
                if (p is null) return new(name, "Not found", required ? "MISSING" : "OPTIONAL", fail);
                var output = p.StandardOutput.ReadLine() ?? "";
                p.WaitForExit(3000);
                return p.ExitCode == 0
                    ? new(name, string.IsNullOrWhiteSpace(output) ? "Available" : output.Trim(), "OK", ok)
                    : new(name, "Not installed", required ? "MISSING" : "OPTIONAL", fail);
            }
            catch
            {
                return new(name, "Not found on PATH", required ? "MISSING" : "OPTIONAL", fail);
            }
        }

        private static DoctorItem CheckDataDir(Brush ok, Brush fail)
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Vector");
            try
            {
                Directory.CreateDirectory(dir);
                var testFile = Path.Combine(dir, ".doctor_write_test");
                File.WriteAllText(testFile, "ok");
                File.Delete(testFile);
                return new("Local Data & SQLite Path", dir, "WRITABLE", ok);
            }
            catch (Exception ex)
            {
                return new("Local Data & SQLite Path", ex.Message, "ERROR", fail);
            }
        }

        private async void OnFixDeps(object sender, RoutedEventArgs e)
        {
            var req = Path.Combine(InstallDir, "engine", "requirements.txt");
            if (!File.Exists(req))
                req = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "engine", "requirements.txt");
            if (!File.Exists(req)) return;

            await Task.Run(() =>
            {
                using var p = Process.Start(new ProcessStartInfo("python", $"-m pip install -r \"{req}\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow  = true,
                });
                p?.WaitForExit(30000);
            });
            RunDoctorChecks();
        }

        private async void OnCheckUpdates(object sender, RoutedEventArgs e)
        {
            TxtUpdateStatus.Text = "Checking GitHub Releases...";
            try
            {
                var json = await Http.GetStringAsync("https://api.github.com/repos/p4inz-code/vector/releases/latest");
                using var doc = JsonDocument.Parse(json);
                var tag = doc.RootElement.GetProperty("tag_name").GetString() ?? "unknown";
                TxtUpdateStatus.Text = $"Latest GitHub release: {tag} (Local: v{SetupVersion})";
            }
            catch
            {
                TxtUpdateStatus.Text = $"No published GitHub release found yet or offline (Local: v{SetupVersion}).";
            }
        }

        private sealed record DoctorItem(string Name, string Detail, string Status, Brush Color);
    }
}
