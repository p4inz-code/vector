using Microsoft.Data.Sqlite;

namespace Vector
{
    public sealed record MonitorEntry(
        long Id,
        string Target,
        string Profile,
        int Depth,
        int IntervalHours,
        string LastRunAt,
        string NextRunAt,
        long LastScanId,
        int LastRiskScore,
        int LastNewCount,
        bool Enabled);

    public static class ScanDatabase
    {
        private static string Conn => $"Data Source={AppSettings.DbPath};Pooling=False";

        private static SqliteConnection OpenDb()
        {
            var db = new SqliteConnection(Conn);
            db.Open();
            db.Execute("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;");
            return db;
        }

        public static void Init()
        {
            Directory.CreateDirectory(AppSettings.DataDir);
            using var db = OpenDb();
            db.Execute(@"
                CREATE TABLE IF NOT EXISTS scans (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    target        TEXT    NOT NULL,
                    started_at    TEXT    NOT NULL,
                    risk_score    INTEGER DEFAULT 0,
                    finding_count INTEGER DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id    INTEGER NOT NULL,
                    target     TEXT    NOT NULL,
                    module     TEXT,
                    severity   TEXT,
                    title      TEXT,
                    detail     TEXT,
                    fix        TEXT,
                    time       TEXT,
                    evidence   TEXT DEFAULT '',
                    confidence TEXT DEFAULT 'Confirmed'
                );
                CREATE TABLE IF NOT EXISTS monitors (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    target          TEXT    NOT NULL UNIQUE,
                    profile         TEXT    NOT NULL DEFAULT 'passive',
                    depth           INTEGER NOT NULL DEFAULT 1,
                    interval_hours  INTEGER NOT NULL DEFAULT 24,
                    last_run_at     TEXT    DEFAULT '',
                    next_run_at     TEXT    NOT NULL,
                    last_scan_id    INTEGER DEFAULT 0,
                    last_risk_score INTEGER DEFAULT 0,
                    last_new_count  INTEGER DEFAULT 0,
                    enabled         INTEGER NOT NULL DEFAULT 1
                );");

            EnsureColumn(db, "findings", "evidence",   "TEXT DEFAULT ''");
            EnsureColumn(db, "findings", "confidence", "TEXT DEFAULT 'Confirmed'");
        }

        private static void EnsureColumn(SqliteConnection db, string table, string col, string def)
        {
            var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var cmd = db.CreateCommand())
            {
                cmd.CommandText = $"PRAGMA table_info({table});";
                using var r = cmd.ExecuteReader();
                while (r.Read()) cols.Add(r.GetString(1));
            }
            if (!cols.Contains(col))
                db.Execute($"ALTER TABLE {table} ADD COLUMN {col} {def};");
        }

        public static long InsertScan(string target)
        {
            using var db = OpenDb();
            var cmd = db.CreateCommand();
            cmd.CommandText = "INSERT INTO scans (target, started_at) VALUES ($t, $d); SELECT last_insert_rowid();";
            cmd.Parameters.AddWithValue("$t", target);
            cmd.Parameters.AddWithValue("$d", DateTime.Now.ToString("o"));
            return (long)(cmd.ExecuteScalar() ?? 0);
        }

        public static void InsertFinding(long scanId, string target, ScanFinding f)
        {
            try
            {
                using var db = OpenDb();
                var cmd = db.CreateCommand();
                cmd.CommandText = @"INSERT INTO findings (scan_id,target,module,severity,title,detail,fix,time,evidence,confidence)
                                    VALUES ($sid,$tg,$m,$s,$ti,$d,$f,$tm,$ev,$cf)";
                cmd.Parameters.AddWithValue("$sid", scanId);
                cmd.Parameters.AddWithValue("$tg",  target);
                cmd.Parameters.AddWithValue("$m",   f.Module);
                cmd.Parameters.AddWithValue("$s",   f.Severity.ToString());
                cmd.Parameters.AddWithValue("$ti",  f.Title);
                cmd.Parameters.AddWithValue("$d",   f.Detail);
                cmd.Parameters.AddWithValue("$f",   f.Fix);
                cmd.Parameters.AddWithValue("$tm",  f.Time.ToString("o"));
                cmd.Parameters.AddWithValue("$ev",  string.IsNullOrEmpty(f.Evidence) ? f.Detail : f.Evidence);
                cmd.Parameters.AddWithValue("$cf",  string.IsNullOrEmpty(f.Confidence) ? "Confirmed" : f.Confidence);
                cmd.ExecuteNonQuery();
            }
            catch (Exception ex) { ErrorSystem.Log($"DB InsertFinding: {ex.Message}"); }
        }

        public static void CompleteScan(long scanId, int riskScore, int findingCount)
        {
            if (scanId <= 0) return;
            try
            {
                using var db = OpenDb();
                var cmd = db.CreateCommand();
                cmd.CommandText = "UPDATE scans SET risk_score = $r, finding_count = $c WHERE id = $id";
                cmd.Parameters.AddWithValue("$r",  riskScore);
                cmd.Parameters.AddWithValue("$c",  findingCount);
                cmd.Parameters.AddWithValue("$id", scanId);
                cmd.ExecuteNonQuery();
            }
            catch (Exception ex) { ErrorSystem.Log($"DB CompleteScan: {ex.Message}"); }
        }

        public static List<(string Target, string StartedAt, int RiskScore, int FindingCount)> GetScanHistory()
        {
            var list = new List<(string, string, int, int)>();
            try
            {
                using var db = OpenDb();
                var cmd = db.CreateCommand();
                cmd.CommandText = "SELECT target, started_at, risk_score, finding_count FROM scans ORDER BY id DESC LIMIT 50";
                using var r = cmd.ExecuteReader();
                while (r.Read())
                    list.Add((r.GetString(0), r.GetString(1), r.GetInt32(2), r.GetInt32(3)));
            }
            catch { }
            return list;
        }

        public static List<ScanFinding> GetFindingsForTarget(string target)
        {
            var list = new List<ScanFinding>();
            try
            {
                using var db = OpenDb();
                var cmd = db.CreateCommand();
                cmd.CommandText = "SELECT module,severity,title,detail,fix,COALESCE(evidence,''),COALESCE(confidence,'Confirmed') FROM findings WHERE target=$t ORDER BY id DESC";
                cmd.Parameters.AddWithValue("$t", target);
                using var r = cmd.ExecuteReader();
                while (r.Read())
                    list.Add(new ScanFinding
                    {
                        Module     = r.GetString(0),
                        Severity   = Enum.TryParse<Severity>(r.GetString(1), out var sv) ? sv : Severity.Info,
                        Title      = r.GetString(2),
                        Detail     = r.GetString(3),
                        Fix        = r.GetString(4),
                        Evidence   = r.GetString(5),
                        Confidence = r.GetString(6),
                    });
            }
            catch { }
            return list;
        }

        public static int GetCriticalCount()
        {
            try
            {
                using var db = OpenDb();
                using var cmd = db.CreateCommand();
                cmd.CommandText = "SELECT COUNT(*) FROM findings WHERE severity='Critical'";
                return Convert.ToInt32(cmd.ExecuteScalar() ?? 0);
            }
            catch { return 0; }
        }

        public static (int RiskScore, List<ScanFinding> Findings) GetPreviousScan(string target, long excludeScanId)
        {
            try
            {
                using var db = OpenDb();
                using var cmd = db.CreateCommand();
                cmd.CommandText = "SELECT id, risk_score FROM scans WHERE target=$t AND id < $id ORDER BY id DESC LIMIT 1";
                cmd.Parameters.AddWithValue("$t",  target);
                cmd.Parameters.AddWithValue("$id", excludeScanId > 0 ? excludeScanId : long.MaxValue);
                using var r = cmd.ExecuteReader();
                if (!r.Read()) return (0, new List<ScanFinding>());
                long prevId   = r.GetInt64(0);
                int  prevRisk = r.GetInt32(1);

                var list = new List<ScanFinding>();
                using var fcmd = db.CreateCommand();
                fcmd.CommandText = "SELECT module,severity,title,detail,fix,COALESCE(evidence,''),COALESCE(confidence,'Confirmed') FROM findings WHERE scan_id=$sid ORDER BY id DESC";
                fcmd.Parameters.AddWithValue("$sid", prevId);
                using var fr = fcmd.ExecuteReader();
                while (fr.Read())
                    list.Add(new ScanFinding
                    {
                        Module     = fr.GetString(0),
                        Severity   = Enum.TryParse<Severity>(fr.GetString(1), out var sv) ? sv : Severity.Info,
                        Title      = fr.GetString(2),
                        Detail     = fr.GetString(3),
                        Fix        = fr.GetString(4),
                        Evidence   = fr.GetString(5),
                        Confidence = fr.GetString(6),
                    });
                return (prevRisk, list);
            }
            catch { return (0, new List<ScanFinding>()); }
        }

        // ── Scheduled Monitors CRUD ───────────────────────────────────────────

        public static void UpsertMonitor(string target, string profile = "passive", int depth = 1, int intervalHours = 24)
        {
            using var db = OpenDb();
            var next = DateTime.UtcNow.AddHours(Math.Max(1, intervalHours)).ToString("o");
            using var cmd = db.CreateCommand();
            cmd.CommandText = @"
                INSERT INTO monitors (target, profile, depth, interval_hours, next_run_at, enabled)
                VALUES ($t, $p, $d, $ih, $nx, 1)
                ON CONFLICT(target) DO UPDATE SET
                    profile=$p, depth=$d, interval_hours=$ih, next_run_at=$nx, enabled=1;";
            cmd.Parameters.AddWithValue("$t",  target);
            cmd.Parameters.AddWithValue("$p",  profile);
            cmd.Parameters.AddWithValue("$d",  Math.Clamp(depth, 1, 3));
            cmd.Parameters.AddWithValue("$ih", Math.Clamp(intervalHours, 1, 720));
            cmd.Parameters.AddWithValue("$nx", next);
            cmd.ExecuteNonQuery();
        }

        public static List<MonitorEntry> GetMonitors()
        {
            var list = new List<MonitorEntry>();
            try
            {
                using var db = OpenDb();
                using var cmd = db.CreateCommand();
                cmd.CommandText = @"SELECT id,target,profile,depth,interval_hours,last_run_at,next_run_at,
                                           last_scan_id,last_risk_score,last_new_count,enabled
                                    FROM monitors ORDER BY id DESC";
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    list.Add(new MonitorEntry(
                        r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetInt32(3),
                        r.GetInt32(4), r.GetString(5), r.GetString(6), r.GetInt64(7),
                        r.GetInt32(8), r.GetInt32(9), r.GetInt32(10) != 0));
                }
            }
            catch { }
            return list;
        }

        public static List<MonitorEntry> GetDueMonitors(DateTime utcNow)
        {
            return GetMonitors()
                .Where(m => m.Enabled && DateTime.TryParse(m.NextRunAt, out var dt) && dt.ToUniversalTime() <= utcNow)
                .ToList();
        }

        public static void UpdateMonitorRun(long id, int intervalHours, long scanId, int riskScore, int newCount)
        {
            try
            {
                using var db = OpenDb();
                var now  = DateTime.UtcNow;
                var next = now.AddHours(Math.Max(1, intervalHours));
                using var cmd = db.CreateCommand();
                cmd.CommandText = @"UPDATE monitors SET last_run_at=$lr, next_run_at=$nx,
                                        last_scan_id=$sid, last_risk_score=$rk, last_new_count=$nc
                                    WHERE id=$id";
                cmd.Parameters.AddWithValue("$lr",  now.ToString("o"));
                cmd.Parameters.AddWithValue("$nx",  next.ToString("o"));
                cmd.Parameters.AddWithValue("$sid", scanId);
                cmd.Parameters.AddWithValue("$rk",  riskScore);
                cmd.Parameters.AddWithValue("$nc",  newCount);
                cmd.Parameters.AddWithValue("$id",  id);
                cmd.ExecuteNonQuery();
            }
            catch (Exception ex) { ErrorSystem.Log($"DB UpdateMonitorRun: {ex.Message}"); }
        }

        public static void SetMonitorEnabled(long id, bool enabled)
        {
            try
            {
                using var db = OpenDb();
                using var cmd = db.CreateCommand();
                cmd.CommandText = "UPDATE monitors SET enabled=$e WHERE id=$id";
                cmd.Parameters.AddWithValue("$e",  enabled ? 1 : 0);
                cmd.Parameters.AddWithValue("$id", id);
                cmd.ExecuteNonQuery();
            }
            catch { }
        }

        public static void DeleteMonitor(long id)
        {
            try
            {
                using var db = OpenDb();
                using var cmd = db.CreateCommand();
                cmd.CommandText = "DELETE FROM monitors WHERE id=$id";
                cmd.Parameters.AddWithValue("$id", id);
                cmd.ExecuteNonQuery();
            }
            catch { }
        }

        public static void ClearAll()
        {
            using var db = OpenDb();
            using var tx = db.BeginTransaction();
            using var cmd = db.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = "DELETE FROM findings; DELETE FROM scans;";
            cmd.ExecuteNonQuery();
            tx.Commit();
        }
    }

    internal static class SqliteExt
    {
        public static void Execute(this SqliteConnection db, string sql)
        {
            var cmd = db.CreateCommand();
            cmd.CommandText = sql;
            cmd.ExecuteNonQuery();
        }
    }
}
