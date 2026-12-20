using System.Text;
using CyberVault.Data;
using CyberVault.Models;
using Microsoft.Data.Sqlite;

namespace CyberVault.Services;

/// <summary>
/// Tamper-evident security audit log. Each entry stores the SHA-256 of the previous
/// entry plus its own content, forming a hash chain: editing or deleting any stored
/// row breaks the chain from that point on, which <see cref="VerifyChain"/> detects.
/// </summary>
public static class AuditService
{
    public static readonly string GenesisHash = new('0', 64);

    // Serialises writers (GUI thread + monitor thread) so the chain stays linear.
    private static readonly object WriteLock = new();

    public static AuditEntry Log(string eventType, string severity, string? path, string? details,
                                 string source = Sources.App, string? oldPath = null)
    {
        AuditEntry entry;
        lock (WriteLock)
        {
            using var c = Database.Open();
            var prev = Database.Scalar(c, "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1;") as string
                       ?? GenesisHash;
            var ts = Time.ToDb(DateTime.UtcNow);
            var hash = ComputeEntryHash(prev, ts, eventType, severity, path, oldPath, details, source);
            var id = Database.Insert(c,
                "INSERT INTO audit_log(ts_utc,event_type,severity,path,old_path,details,source,prev_hash,entry_hash) " +
                "VALUES($ts,$t,$s,$p,$o,$d,$src,$prev,$h);",
                ("$ts", ts), ("$t", eventType), ("$s", severity), ("$p", path), ("$o", oldPath),
                ("$d", details), ("$src", source), ("$prev", prev), ("$h", hash));

            entry = new AuditEntry
            {
                Id = id, TimestampText = ts, TimestampUtc = Time.FromDb(ts), EventType = eventType,
                Severity = severity, Path = path, OldPath = oldPath, Details = details, Source = source,
                PrevHash = prev, EntryHash = hash,
            };
        }
        AppEvents.RaiseAudit(entry);
        return entry;
    }

    public static string ComputeEntryHash(string prev, string ts, string type, string severity,
                                          string? path, string? oldPath, string? details, string source)
    {
        // Length-prefix every field so different field splits can never produce the same text.
        var sb = new StringBuilder();
        foreach (var f in new[] { prev, ts, type, severity, path ?? "", oldPath ?? "", details ?? "", source })
            sb.Append(f.Length).Append(':').Append(f).Append('|');
        return HashService.HashText(sb.ToString());
    }

    public static List<AuditEntry> Query(AuditFilter f)
    {
        var where = new List<string>();
        var args = new List<(string, object?)>();
        if (f.FromUtc.HasValue) { where.Add("ts_utc >= $from"); args.Add(("$from", Time.ToDb(f.FromUtc.Value))); }
        if (f.ToUtc.HasValue) { where.Add("ts_utc <= $to"); args.Add(("$to", Time.ToDb(f.ToUtc.Value))); }
        if (!string.IsNullOrWhiteSpace(f.EventType)) { where.Add("event_type = $et"); args.Add(("$et", f.EventType)); }
        if (f.EventTypes is { Length: > 0 })
        {
            var names = f.EventTypes.Select((t, i) => $"$ets{i}").ToArray();
            where.Add($"event_type IN ({string.Join(",", names)})");
            for (int i = 0; i < names.Length; i++) args.Add((names[i], f.EventTypes[i]));
        }
        if (!string.IsNullOrWhiteSpace(f.Severity)) { where.Add("severity = $sev"); args.Add(("$sev", f.Severity)); }
        if (!string.IsNullOrWhiteSpace(f.Source)) { where.Add("source = $src"); args.Add(("$src", f.Source)); }
        if (!string.IsNullOrWhiteSpace(f.PathContains))
        {
            where.Add("(path LIKE $pc ESCAPE '\\' OR old_path LIKE $pc ESCAPE '\\')");
            var esc = f.PathContains.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");
            args.Add(("$pc", $"%{esc}%"));
        }
        if (f.InvestigationId.HasValue)
        {
            where.Add("id IN (SELECT audit_id FROM investigation_events WHERE investigation_id = $inv)");
            args.Add(("$inv", f.InvestigationId.Value));
        }

        // Newest N entries, optionally returned oldest-first.
        var sql = "SELECT * FROM audit_log" + (where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : "") +
                  " ORDER BY id DESC LIMIT $limit";
        if (f.Ascending) sql = $"SELECT * FROM ({sql}) ORDER BY id ASC";
        args.Add(("$limit", f.Limit));

        using var c = Database.Open();
        using var cmd = Database.Cmd(c, sql + ";", args.ToArray());
        using var r = cmd.ExecuteReader();
        var list = new List<AuditEntry>();
        while (r.Read()) list.Add(Read(r));
        return list;
    }

    public static AuditEntry? Get(long id)
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM audit_log WHERE id=$id;", ("$id", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? Read(r) : null;
    }

    public static int CountSince(DateTime sinceUtc, string? severity = null)
    {
        using var c = Database.Open();
        var sql = "SELECT COUNT(*) FROM audit_log WHERE ts_utc >= $since" + (severity != null ? " AND severity=$sev" : "") + ";";
        return Convert.ToInt32(Database.Scalar(c, sql, ("$since", Time.ToDb(sinceUtc)), ("$sev", severity)));
    }

    public static List<string> DistinctEventTypes()
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT DISTINCT event_type FROM audit_log ORDER BY event_type;");
        using var r = cmd.ExecuteReader();
        var list = new List<string>();
        while (r.Read()) list.Add(r.GetString(0));
        return list;
    }

    /// <summary>Re-computes every entry hash in order and checks each link of the chain.</summary>
    public static ChainResult VerifyChain()
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM audit_log ORDER BY id ASC;");
        using var r = cmd.ExecuteReader();
        var expectedPrev = GenesisHash;
        int n = 0;
        while (r.Read())
        {
            var e = Read(r);
            n++;
            if (!string.Equals(e.PrevHash, expectedPrev, StringComparison.OrdinalIgnoreCase))
                return new(false, n, e.Id, $"Chain broken at entry #{e.Id}: it does not point to the previous entry (an entry before it was deleted or altered).");
            var recomputed = ComputeEntryHash(e.PrevHash, e.TimestampText, e.EventType, e.Severity, e.Path, e.OldPath, e.Details, e.Source);
            if (!string.Equals(recomputed, e.EntryHash, StringComparison.OrdinalIgnoreCase))
                return new(false, n, e.Id, $"Entry #{e.Id} content does not match its stored hash (the entry was altered).");
            expectedPrev = e.EntryHash;
        }
        return new(true, n, null, n == 0 ? "The audit log is empty." : $"All {n} audit entries verified. The hash chain is intact.");
    }

    public static void ExportCsv(IEnumerable<AuditEntry> entries, string file)
    {
        static string Q(string? s) => "\"" + (s ?? "").Replace("\"", "\"\"") + "\"";
        var sb = new StringBuilder("Id,TimestampUtc,LocalTime,Severity,EventType,Path,OldPath,Details,Source,PrevHash,EntryHash\r\n");
        foreach (var e in entries)
            sb.AppendJoin(',', e.Id, Q(e.TimestampText), Q(Time.Local(e.TimestampUtc)), Q(e.Severity), Q(e.EventType),
                Q(e.Path), Q(e.OldPath), Q(e.Details), Q(e.Source), Q(e.PrevHash), Q(e.EntryHash)).Append("\r\n");
        File.WriteAllText(file, sb.ToString(), new UTF8Encoding(true));
    }

    private static AuditEntry Read(SqliteDataReader r)
    {
        var ts = r.Str("ts_utc")!;
        return new AuditEntry
        {
            Id = r.Long("id"),
            TimestampText = ts,
            TimestampUtc = Time.FromDb(ts),
            EventType = r.Str("event_type")!,
            Severity = r.Str("severity")!,
            Path = r.Str("path"),
            OldPath = r.Str("old_path"),
            Details = r.Str("details"),
            Source = r.Str("source")!,
            PrevHash = r.Str("prev_hash")!,
            EntryHash = r.Str("entry_hash")!,
        };
    }
}
