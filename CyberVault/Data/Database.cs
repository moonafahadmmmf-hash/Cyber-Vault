using System.Globalization;
using Microsoft.Data.Sqlite;

namespace CyberVault.Data;

/// <summary>
/// Local SQLite storage for the vault, audit log and investigations.
/// Every call opens its own short-lived connection, so the GUI thread and the
/// background monitoring thread never share a connection object.
/// </summary>
public static class Database
{
    public static string DataDirectory { get; private set; } = "";
    public static string DbPath { get; private set; } = "";
    public static string EvidenceDirectory => Path.Combine(DataDirectory, "Evidence");

    private static string _connectionString = "";

    public static void Initialize(string? dataDirectory = null)
    {
        DataDirectory = Path.GetFullPath(dataDirectory ?? Path.Combine(AppContext.BaseDirectory, "VaultData"));
        Directory.CreateDirectory(DataDirectory);
        Directory.CreateDirectory(EvidenceDirectory);
        DbPath = Path.Combine(DataDirectory, "cybervault.db");

        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = DbPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            DefaultTimeout = 30,
            Pooling = true,
        }.ToString();

        using var c = Open();
        Exec(c, "PRAGMA journal_mode=WAL;");
        Exec(c, Schema);
    }

    public static SqliteConnection Open()
    {
        var c = new SqliteConnection(_connectionString);
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "PRAGMA foreign_keys=ON;";
        cmd.ExecuteNonQuery();
        return c;
    }

    public static SqliteCommand Cmd(SqliteConnection c, string sql, params (string Name, object? Value)[] args)
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (name, value) in args)
            cmd.Parameters.AddWithValue(name, value ?? DBNull.Value);
        return cmd;
    }

    public static int Exec(SqliteConnection c, string sql, params (string, object?)[] args)
    {
        using var cmd = Cmd(c, sql, args);
        return cmd.ExecuteNonQuery();
    }

    public static object? Scalar(SqliteConnection c, string sql, params (string, object?)[] args)
    {
        using var cmd = Cmd(c, sql, args);
        var r = cmd.ExecuteScalar();
        return r is DBNull ? null : r;
    }

    public static long Insert(SqliteConnection c, string sql, params (string, object?)[] args)
    {
        Exec(c, sql, args);
        return (long)Scalar(c, "SELECT last_insert_rowid();")!;
    }

    // ---- reader helpers -------------------------------------------------
    public static string? Str(this SqliteDataReader r, string col)
    {
        int i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? null : r.GetString(i);
    }

    public static long Long(this SqliteDataReader r, string col)
    {
        int i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? 0 : r.GetInt64(i);
    }

    public static long? LongN(this SqliteDataReader r, string col)
    {
        int i = r.GetOrdinal(col);
        return r.IsDBNull(i) ? null : r.GetInt64(i);
    }

    public static DateTime? TimeN(this SqliteDataReader r, string col)
    {
        var s = r.Str(col);
        return s == null ? null : Time.FromDb(s);
    }

    private const string Schema = """
        CREATE TABLE IF NOT EXISTS vault_files(
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            path            TEXT NOT NULL UNIQUE COLLATE NOCASE,
            name            TEXT NOT NULL,
            size            INTEGER NOT NULL DEFAULT 0,
            created_utc     TEXT,
            modified_utc    TEXT,
            accessed_utc    TEXT,
            attributes      TEXT,
            owner           TEXT,
            added_utc       TEXT NOT NULL,
            baseline_hash   TEXT,
            baseline_utc    TEXT,
            last_hash       TEXT,
            last_check_utc  TEXT,
            status          TEXT NOT NULL DEFAULT 'No Baseline');

        CREATE TABLE IF NOT EXISTS integrity_checks(
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id         INTEGER NOT NULL REFERENCES vault_files(id) ON DELETE CASCADE,
            path            TEXT NOT NULL,
            ts_utc          TEXT NOT NULL,
            expected_hash   TEXT,
            actual_hash     TEXT,
            result          TEXT NOT NULL,
            trigger_source  TEXT NOT NULL);

        CREATE TABLE IF NOT EXISTS monitor_targets(
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            path            TEXT NOT NULL UNIQUE COLLATE NOCASE,
            is_file         INTEGER NOT NULL,
            include_subdirs INTEGER NOT NULL,
            enabled         INTEGER NOT NULL DEFAULT 0,
            added_utc       TEXT NOT NULL);

        CREATE TABLE IF NOT EXISTS audit_log(
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            ts_utc          TEXT NOT NULL,
            event_type      TEXT NOT NULL,
            severity        TEXT NOT NULL,
            path            TEXT,
            old_path        TEXT,
            details         TEXT,
            source          TEXT NOT NULL,
            prev_hash       TEXT NOT NULL,
            entry_hash      TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS ix_audit_ts   ON audit_log(ts_utc);
        CREATE INDEX IF NOT EXISTS ix_audit_path ON audit_log(path);

        CREATE TABLE IF NOT EXISTS investigations(
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            case_no         TEXT NOT NULL DEFAULT '',
            title           TEXT NOT NULL,
            description     TEXT,
            analyst         TEXT,
            status          TEXT NOT NULL DEFAULT 'Open',
            created_utc     TEXT NOT NULL,
            closed_utc      TEXT);

        CREATE TABLE IF NOT EXISTS investigation_files(
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            file_id          INTEGER REFERENCES vault_files(id) ON DELETE SET NULL,
            path             TEXT NOT NULL COLLATE NOCASE,
            baseline_hash    TEXT,
            linked_utc       TEXT NOT NULL,
            UNIQUE(investigation_id, path));

        CREATE TABLE IF NOT EXISTS investigation_events(
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            audit_id         INTEGER NOT NULL REFERENCES audit_log(id),
            linked_utc       TEXT NOT NULL,
            PRIMARY KEY(investigation_id, audit_id));

        CREATE TABLE IF NOT EXISTS investigation_notes(
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            ts_utc           TEXT NOT NULL,
            author           TEXT,
            note             TEXT NOT NULL);

        CREATE TABLE IF NOT EXISTS evidence_copies(
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
            source_path      TEXT NOT NULL,
            copy_path        TEXT NOT NULL,
            source_hash      TEXT NOT NULL,
            copy_hash        TEXT NOT NULL,
            verified         INTEGER NOT NULL,
            ts_utc           TEXT NOT NULL);
        """;
}

/// <summary>Timestamps are stored as fixed-width ISO-8601 UTC strings so they sort correctly as text.</summary>
public static class Time
{
    private const string DbFormat = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'";

    public static string ToDb(DateTime t) =>
        t.ToUniversalTime().ToString(DbFormat, CultureInfo.InvariantCulture);

    public static string? ToDb(DateTime? t) => t.HasValue ? ToDb(t.Value) : null;

    public static DateTime FromDb(string s) =>
        DateTime.Parse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);

    public static string Local(DateTime utc) => utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");

    public static string Local(DateTime? utc) => utc.HasValue ? Local(utc.Value) : "—";

    public static string Duration(TimeSpan d) =>
        d.TotalDays >= 1 ? $"{(int)d.TotalDays}d {d.Hours}h {d.Minutes}m"
        : d.TotalHours >= 1 ? $"{(int)d.TotalHours}h {d.Minutes}m"
        : d.TotalMinutes >= 1 ? $"{(int)d.TotalMinutes}m {d.Seconds}s"
        : $"{d.Seconds}s";
}
