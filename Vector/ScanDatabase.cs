using Microsoft.Data.Sqlite;

namespace Vector
{
    public static class ScanDatabase
    {
        private static string Conn => $"Data Source={AppSettings.DbPath}";

        public static void Init()
        {
            Directory.CreateDirectory(AppSettings.DataDir);
            using var db = new SqliteConnection(Conn);
            db.Open();
            db.Execute(@"
                CREATE TABLE IF NOT EXISTS scans (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    target      TEXT    NOT NULL,
                    started_at  TEXT    NOT NULL,
                    risk_score  INTEGER DEFAULT 0,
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
                    time       TEXT
                );");
        }

        public static long InsertScan(string target)
        {
            using var db = new SqliteConnection(Conn);
            db.Open();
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
                using var db = new SqliteConnection(Conn);
                db.Open();
                var cmd = db.CreateCommand();
                cmd.CommandText = @"INSERT INTO findings (scan_id,target,module,severity,title,detail,fix,time)
                                    VALUES ($sid,$tg,$m,$s,$ti,$d,$f,$tm)";
                cmd.Parameters.AddWithValue("$sid", scanId);
                cmd.Parameters.AddWithValue("$tg",  target);
                cmd.Parameters.AddWithValue("$m",   f.Module);
                cmd.Parameters.AddWithValue("$s",   f.Severity.ToString());
                cmd.Parameters.AddWithValue("$ti",  f.Title);
                cmd.Parameters.AddWithValue("$d",   f.Detail);
                cmd.Parameters.AddWithValue("$f",   f.Fix);
                cmd.Parameters.AddWithValue("$tm",  f.Time.ToString("o"));
                cmd.ExecuteNonQuery();
            }
            catch (Exception ex) { ErrorSystem.Log($"DB InsertFinding: {ex.Message}"); }
        }

        public static void CompleteScan(long scanId, int riskScore, int findingCount)
        {
            if (scanId <= 0) return;
            try
            {
                using var db = new SqliteConnection(Conn);
                db.Open();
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
                using var db = new SqliteConnection(Conn);
                db.Open();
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
                using var db = new SqliteConnection(Conn);
                db.Open();
                var cmd = db.CreateCommand();
                cmd.CommandText = "SELECT module,severity,title,detail,fix FROM findings WHERE target=$t ORDER BY id DESC";
                cmd.Parameters.AddWithValue("$t", target);
                using var r = cmd.ExecuteReader();
                while (r.Read())
                    list.Add(new ScanFinding
                    {
                        Module   = r.GetString(0),
                        Severity = Enum.TryParse<Severity>(r.GetString(1), out var sv) ? sv : Severity.Info,
                        Title    = r.GetString(2),
                        Detail   = r.GetString(3),
                        Fix      = r.GetString(4),
                    });
            }
            catch { }
            return list;
        }

        public static int GetCriticalCount()
        {
            try
            {
                using var db = new SqliteConnection(Conn);
                db.Open();
                var cmd = db.CreateCommand();
                cmd.CommandText = "SELECT COUNT(*) FROM findings WHERE severity='Critical'";
                return Convert.ToInt32(cmd.ExecuteScalar() ?? 0);
            }
            catch { return 0; }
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
