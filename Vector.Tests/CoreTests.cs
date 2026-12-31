using System;
using System.IO;
using System.Linq;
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
            Assert.Equal(36, engine.Modules.Count);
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

        [Theory]
        [InlineData("https://stripe.com/docs", "stripe.com")]
        [InlineData("http://shopify.com/", "shopify.com")]
        [InlineData("paypal.com", "paypal.com")]
        [InlineData("https://t.co/abc", "t.co")]
        [InlineData("10.0.0.0/24", "10.0.0.0/24")]
        public void NormalizeTarget_PreservesLeadingTargetChars(string raw, string expected)
        {
            Assert.Equal(expected, ScanPage.NormalizeTarget(raw));
        }

        [Fact]
        public void WorkspaceManager_RoundTripsFindingsWithoutBrushCycle()
        {
            var wsName = $"test_ws_{Guid.NewGuid():N}";
            try
            {
                var ws = new Workspace
                {
                    Name      = wsName,
                    Target    = "example.com",
                    RiskScore = 36,
                    Findings  = new()
                    {
                        new ScanFinding
                        {
                            Module   = "headers",
                            Severity = Severity.High,
                            Title    = "Missing HSTS",
                            Detail   = "No HSTS header",
                            Fix      = "Add HSTS",
                        }
                    }
                };
                WorkspaceManager.Save(ws);
                var loaded = WorkspaceManager.Load(wsName);
                Assert.NotNull(loaded);
                Assert.Equal("example.com", loaded!.Target);
                Assert.Single(loaded.Findings);
                Assert.Equal("Missing HSTS", loaded.Findings[0].Title);
            }
            finally
            {
                WorkspaceManager.Delete(wsName);
            }
        }

        [Fact]
        public void VectorCaseFormat_EncryptsAndRejectsWrongPassword()
        {
            var tmp = Path.Combine(Path.GetTempPath(), $"vec_{Guid.NewGuid():N}.veccase");
            try
            {
                var ws = new Workspace
                {
                    Name      = "case-test",
                    Target    = "example.com",
                    RiskScore = 42,
                    Findings  = new() { new ScanFinding { Module = "dns", Severity = Severity.Info, Title = "A record", Detail = "93.184.216.34", Evidence = "93.184.216.34" } }
                };
                VectorCaseFormat.SaveEncrypted(ws, "StrongPass!23", tmp);
                var loaded = VectorCaseFormat.LoadEncrypted(tmp, "StrongPass!23");
                Assert.Equal("example.com", loaded.Target);
                Assert.Single(loaded.Findings);
                Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() =>
                    VectorCaseFormat.LoadEncrypted(tmp, "WrongPass"));
            }
            finally
            {
                if (File.Exists(tmp)) File.Delete(tmp);
            }
        }

        [Fact]
        public void ReportExporter_ExportsHtmlWithEvidence()
        {
            var tmp = Path.Combine(Path.GetTempPath(), $"vec_{Guid.NewGuid():N}.html");
            try
            {
                var findings = new[]
                {
                    new ScanFinding { Module = "headers", Severity = Severity.High, Title = "Missing HSTS", Detail = "No HSTS", Evidence = "HTTP/1.1 200 OK", Fix = "Add HSTS" }
                };
                ReportExporter.ExportHtml("example.com", findings, 30, tmp);
                var html = File.ReadAllText(tmp);
                Assert.Contains("Missing HSTS", html);
                Assert.Contains("HTTP/1.1 200 OK", html);
            }
            finally
            {
                if (File.Exists(tmp)) File.Delete(tmp);
            }
        }

        [Fact]
        public void ScanDiff_DetectsNewResolvedAndPersistent()
        {
            var prev = new[]
            {
                new ScanFinding { Module = "headers", Severity = Severity.High, Title = "Missing HSTS" },
                new ScanFinding { Module = "dns", Severity = Severity.Medium, Title = "Missing DMARC" },
            };
            var curr = new[]
            {
                new ScanFinding { Module = "headers", Severity = Severity.High, Title = "Missing HSTS" },
                new ScanFinding { Module = "ssl", Severity = Severity.Critical, Title = "Expired Cert" },
            };

            var diff = ScanDiff.Compare(prev, 25, curr, 45);
            Assert.Equal(1, diff.NewCount);
            Assert.Equal(1, diff.ResolvedCount);
            Assert.Equal(1, diff.PersistentCount);
            Assert.Equal(20, diff.RiskDelta);
        }

        [Fact]
        public void ExposureCorrelator_DetectsCompoundingChains()
        {
            var findings = new[]
            {
                new ScanFinding { Module = "dns", Severity = Severity.Medium, Title = "Missing DMARC record" },
                new ScanFinding { Module = "mx", Severity = Severity.Medium, Title = "Missing SPF record" },
                new ScanFinding { Module = "cors", Severity = Severity.High, Title = "Wildcard CORS origin" },
                new ScanFinding { Module = "cookies", Severity = Severity.Medium, Title = "Missing HttpOnly flag" },
            };

            var chains = ExposureCorrelator.Analyze(findings);
            Assert.Equal(2, chains.Count);
            Assert.Contains(chains, c => c.Name.Contains("Email Spoofing"));
            Assert.Contains(chains, c => c.Name.Contains("Session Exfiltration"));
        }

        [Fact]
        public void VectorCase_RoundTripsAllDataAndExportsAllFormats()
        {
            var dir = Path.Combine(Path.GetTempPath(), $"vec_case_{Guid.NewGuid():N}");
            Directory.CreateDirectory(dir);
            try
            {
                var casePath = Path.Combine(dir, "audit.veccase");
                var ws = new Workspace
                {
                    Name      = "Acme Audit",
                    Target    = "example.com",
                    RiskScore = 62,
                    Findings  = new()
                    {
                        new ScanFinding
                        {
                            Module     = "headers",
                            Severity   = Severity.High,
                            Title      = "Missing HSTS",
                            Detail     = "Strict-Transport-Security absent",
                            Evidence   = "HTTP/1.1 200 OK (no HSTS)",
                            Confidence = "Confirmed",
                            Fix        = "Enable HSTS",
                        }
                    }
                };

                VectorCaseFormat.SaveEncrypted(ws, "Str0ngPass!", casePath);
                var raw = File.ReadAllBytes(casePath);
                Assert.Equal("VECCASE2", System.Text.Encoding.ASCII.GetString(raw, 0, 8));

                // Flipping a header byte must fail AES-GCM AAD authentication
                var tampered = (byte[])raw.Clone();
                tampered[12] ^= 0xFF;
                var tamperedPath = Path.Combine(dir, "tampered.veccase");
                File.WriteAllBytes(tamperedPath, tampered);
                Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(
                    () => VectorCaseFormat.LoadEncrypted(tamperedPath, "Str0ngPass!"));

                Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(
                    () => VectorCaseFormat.LoadEncrypted(casePath, "WrongPass"));

                var loaded = VectorCaseFormat.LoadEncrypted(casePath, "Str0ngPass!");
                Assert.Equal("Acme Audit", loaded.Name);
                Assert.Equal("example.com", loaded.Target);
                Assert.Equal(62, loaded.RiskScore);
                Assert.Single(loaded.Findings);
                Assert.Equal("HTTP/1.1 200 OK (no HSTS)", loaded.Findings[0].Evidence);

                var txtPath    = Path.Combine(dir, "out.txt");
                var sarifPath  = Path.Combine(dir, "out.sarif");
                var xmlPath    = Path.Combine(dir, "out.xml");
                var ndjsonPath = Path.Combine(dir, "out.ndjson");

                ReportExporter.ExportText(loaded.Target, loaded.Findings, loaded.RiskScore, txtPath);
                ReportExporter.ExportSarif(loaded.Target, loaded.Findings, loaded.RiskScore, sarifPath);
                ReportExporter.ExportXml(loaded.Target, loaded.Findings, loaded.RiskScore, xmlPath);
                ReportExporter.ExportNdjson(loaded.Target, loaded.Findings, loaded.RiskScore, ndjsonPath);

                Assert.Contains("HTTP/1.1 200 OK (no HSTS)", File.ReadAllText(txtPath));
                Assert.Contains("\"version\": \"2.1.0\"", File.ReadAllText(sarifPath));
                Assert.Contains("<vectorReport", File.ReadAllText(xmlPath));
                Assert.Contains("\"module\":\"headers\"", File.ReadAllText(ndjsonPath));
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        }

        [Fact]
        public void ParseBatchTargets_DeduplicatesAndRejectsUnsafe()
        {
            var res = ScanPage.ParseBatchTargets("https://a.com/path, b.com; -bad, https://A.COM");
            Assert.Equal(2, res.Count);
            Assert.Equal("a.com", res[0]);
            Assert.Equal("b.com", res[1]);
        }

        [Fact]
        public void IocExtractor_ExtractsUniqueIpsHostsCvesAndEmails()
        {
            var findings = new[]
            {
                new ScanFinding
                {
                    Module   = "dns",
                    Title    = "A record — api.example.com",
                    Detail   = "Resolves to 104.21.16.1 and 104.21.16.1",
                    Evidence = "Contact sec@example.com or CVE-2024-12345",
                }
            };

            var summary = IocExtractor.Extract(findings);
            Assert.Contains("104.21.16.1", summary.Ips);
            Assert.Contains("api.example.com", summary.Hosts);
            Assert.Contains("CVE-2024-12345", summary.Cves);
            Assert.Contains("sec@example.com", summary.Emails);
        }

        [Fact]
        public void IocExtractor_AcceptsArbitraryTldsAndRejectsAssetNames()
        {
            var findings = new[]
            {
                new ScanFinding
                {
                    Module = "wayback",
                    Title  = "Archived endpoints",
                    Detail = "portal.acme.security auth.corp.co.jp app.bundle.js icon.png v1.2.3",
                }
            };
            var summary = IocExtractor.Extract(findings);
            Assert.Contains("portal.acme.security", summary.Hosts);
            Assert.Contains("auth.corp.co.jp", summary.Hosts);
            Assert.DoesNotContain("app.bundle.js", summary.Hosts);
            Assert.DoesNotContain("icon.png", summary.Hosts);
        }

        [Fact]
        public void ScanEngine_ProfileTagsMatchExpectedModules()
        {
            var engine = new ScanEngine();
            engine.InitModules();

            engine.ApplyProfile("passive");
            Assert.Equal(16, engine.Modules.Count(m => m.IsEnabled));

            engine.ApplyProfile("web");
            Assert.Equal(10, engine.Modules.Count(m => m.IsEnabled));

            engine.ApplyProfile("all");
            Assert.Equal(36, engine.Modules.Count(m => m.IsEnabled));
        }

        [Fact]
        public void ScanDatabase_MonitorsCrudAndEvidenceRoundTrip()
        {
            ScanDatabase.Init();
            var target = $"mon-{Guid.NewGuid():N}.example.com";
            ScanDatabase.UpsertMonitor(target, "passive", 1, 12);
            var list = ScanDatabase.GetMonitors();
            var m = Assert.Single(list, x => x.Target == target);
            Assert.Equal(12, m.IntervalHours);
            Assert.True(m.Enabled);

            ScanDatabase.SetMonitorEnabled(m.Id, false);
            var disabled = Assert.Single(ScanDatabase.GetMonitors(), x => x.Id == m.Id);
            Assert.False(disabled.Enabled);

            var scanId = ScanDatabase.InsertScan(target);
            ScanDatabase.InsertFinding(scanId, target, new ScanFinding
            {
                Module     = "js_secrets",
                Severity   = Severity.High,
                Title      = "JS secret exposed",
                Detail     = "Masked token",
                Evidence   = "AKIA••••1234 in app.js",
                Confidence = "Confirmed",
            });
            ScanDatabase.CompleteScan(scanId, 45, 1);

            var loaded = ScanDatabase.GetFindingsForTarget(target);
            Assert.Contains(loaded, f => f.Evidence == "AKIA••••1234 in app.js" && f.Confidence == "Confirmed");

            ScanDatabase.DeleteMonitor(m.Id);
            Assert.DoesNotContain(ScanDatabase.GetMonitors(), x => x.Id == m.Id);
        }

        [Fact]
        public void EntityGraphBuilder_ProducesDeterministicFiveColumnDag()
        {
            var findings = new[]
            {
                new ScanFinding { Module = "dns", Severity = Severity.Info, Title = "A record", Detail = "api.example.com -> 93.184.216.34" },
                new ScanFinding { Module = "asn_bgp", Severity = Severity.Low, Title = "RPKI unknown", Detail = "AS15133 93.184.216.0/24" },
                new ScanFinding { Module = "js_secrets", Severity = Severity.High, Title = "JS secret exposed", Detail = "AKIA••••1234" },
            };
            var iocs   = IocExtractor.Extract(findings);
            var chains = ExposureCorrelator.Analyze(findings);
            var graph  = EntityGraphBuilder.Build("example.com", findings, iocs, chains, GraphLayerFilter.All);

            Assert.Contains(graph.Nodes, n => n.Column == 0 && n.Kind == GraphNodeKind.Target);
            Assert.Contains(graph.Nodes, n => n.Column == 1 && n.Label == "api.example.com");
            Assert.Contains(graph.Nodes, n => n.Column == 2 && n.Kind == GraphNodeKind.Ip && n.Label == "93.184.216.34");
            Assert.Contains(graph.Nodes, n => n.Column == 2 && n.Kind == GraphNodeKind.Asn && n.Label == "AS15133");
            Assert.Contains(graph.Nodes, n => n.Column == 4 && n.Kind == GraphNodeKind.Finding);
            Assert.NotEmpty(graph.Edges);
        }

        [Fact]
        public void BrandVersion_MatchesRootVersionFile()
        {
            var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "VERSION"));
            if (File.Exists(root))
            {
                Assert.Equal(File.ReadAllText(root).Trim(), Brand.Version);
            }
            Assert.False(string.IsNullOrWhiteSpace(Brand.Version));
        }
    }
}
