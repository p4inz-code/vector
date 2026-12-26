using System;
using System.IO;
using Vector;
using Xunit;

namespace Vector.Tests
{
    public class CoreTests
    {
        [Theory]
        [InlineData("example.com", true)]
        [InlineData("sub.example.co.uk", true)]
        [InlineData("192.168.1.1", true)]
        [InlineData("10.0.0.0/24", true)]
        [InlineData("", false)]
        [InlineData("-sV", false)]
        [InlineData("--modules", false)]
        [InlineData("example.com\" --help", false)]
        [InlineData("example.com\nfoo", false)]
        public void TargetValidation_RejectsUnsafeTargets(string target, bool expected)
        {
            Assert.Equal(expected, PythonBridge.IsValidTarget(target));
        }

        [Fact]
        public void ExportCsv_NeutralizesFormulaInjection()
        {
            var tmp = Path.Combine(Path.GetTempPath(), $"vec_csv_{Guid.NewGuid():N}.csv");
            try
            {
                var findings = new[]
                {
                    new ScanFinding
                    {
                        Module   = "headers",
                        Severity = Severity.Medium,
                        Title    = "=cmd|'/C calc'!A0",
                        Detail   = "+1+1",
                        Fix      = "Quote \"fix\"",
                    }
                };

                ReportExporter.ExportCsv("example.com", findings, tmp);
                var csv = File.ReadAllText(tmp);

                Assert.Contains("\"'=cmd|'/C calc'!A0\"", csv);
                Assert.Contains("\"'+1+1\"", csv);
                Assert.Contains("\"Quote \"\"fix\"\"\"", csv);
            }
            finally
            {
                if (File.Exists(tmp)) File.Delete(tmp);
            }
        }

        [Fact]
        public void LicenseEngine_UnlocksAllModulesUnderGpl()
        {
            LicenseEngine.Init();
            Assert.True(LicenseEngine.IsPro);
            Assert.True(LicenseEngine.HasAccess);

            var engine = new ScanEngine();
            engine.InitModules();
            Assert.Equal(29, engine.Modules.Count);
        }

        [Fact]
        public void ScanDatabase_PersistsFindingsAndTotals()
        {
            ScanDatabase.Init();
            var scanId = ScanDatabase.InsertScan("test.example.com");
            Assert.True(scanId > 0);

            ScanDatabase.InsertFinding(scanId, "test.example.com", new ScanFinding
            {
                Module   = "dns",
                Severity = Severity.Info,
                Title    = "SPF record found",
                Detail   = "v=spf1 ~all",
                Fix      = "",
            });
            ScanDatabase.CompleteScan(scanId, 12, 1);

            var findings = ScanDatabase.GetFindingsForTarget("test.example.com");
            Assert.Contains(findings, f => f.Module == "dns" && f.Title == "SPF record found");
        }
    }
}
