using CyberVault.Data;
using CyberVault.Models;
using Microsoft.Data.Sqlite;

namespace CyberVault.Services;

/// <summary>
/// Forensic investigation cases: linking evidence files and audit events, analyst notes,
/// and preserved (hash-verified, read-only) evidence copies. Cases are closed, never deleted.
/// </summary>
public static class InvestigationService
{
    public static Investigation Create(string title, string? description, string? analyst)
    {
        long id;
        using (var c = Database.Open())
        {
            id = Database.Insert(c,
                "INSERT INTO investigations(title,description,analyst,status,created_utc) VALUES($t,$d,$a,'Open',$c);",
                ("$t", title.Trim()), ("$d", description), ("$a", analyst), ("$c", Time.ToDb(DateTime.UtcNow)));
            Database.Exec(c, "UPDATE investigations SET case_no=$n WHERE id=$id;",
                ("$n", $"CV-{DateTime.Now:yyyy}-{id:D4}"), ("$id", id));
        }
        var inv = Get(id)!;
        AuditService.Log(EventTypes.InvestigationCreated, Severity.Info, null,
            $"Investigation {inv.CaseNo} opened: \"{inv.Title}\"" + (string.IsNullOrWhiteSpace(analyst) ? "" : $" by {analyst}."));
        AppEvents.RaiseInvestigations();
        return inv;
    }

    public static void Update(long id, string title, string? description, string? analyst)
    {
        using (var c = Database.Open())
            Database.Exec(c, "UPDATE investigations SET title=$t, description=$d, analyst=$a WHERE id=$id;",
                ("$t", title.Trim()), ("$d", description), ("$a", analyst), ("$id", id));
        AppEvents.RaiseInvestigations();
    }

    public static void SetStatus(long id, string status)
    {
        var inv = Get(id) ?? throw new InvalidOperationException("Unknown investigation.");
        using (var c = Database.Open())
            Database.Exec(c, "UPDATE investigations SET status=$s, closed_utc=$cl WHERE id=$id;",
                ("$s", status), ("$cl", status == "Closed" ? Time.ToDb(DateTime.UtcNow) : null), ("$id", id));
        AuditService.Log(EventTypes.InvestigationStatus, Severity.Info, null, $"Investigation {inv.CaseNo} status changed: {inv.Status} → {status}.");
        AppEvents.RaiseInvestigations();
    }

    public static List<Investigation> GetAll()
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM investigations ORDER BY id DESC;");
        using var r = cmd.ExecuteReader();
        var list = new List<Investigation>();
        while (r.Read()) list.Add(ReadInv(r));
        return list;
    }

    public static Investigation? Get(long id)
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM investigations WHERE id=$id;", ("$id", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadInv(r) : null;
    }

    public static int OpenCount()
    {
        using var c = Database.Open();
        return Convert.ToInt32(Database.Scalar(c, "SELECT COUNT(*) FROM investigations WHERE status='Open';"));
    }

    // ------------------------------------------------------------- evidence files

    public static bool LinkFile(long invId, VaultFile f)
    {
        var inv = Get(invId)!;
        int n;
        using (var c = Database.Open())
            n = Database.Exec(c,
                "INSERT OR IGNORE INTO investigation_files(investigation_id,file_id,path,baseline_hash,linked_utc) VALUES($i,$f,$p,$h,$t);",
                ("$i", invId), ("$f", f.Id), ("$p", f.Path), ("$h", f.BaselineHash), ("$t", Time.ToDb(DateTime.UtcNow)));
        if (n > 0)
        {
            AuditService.Log(EventTypes.EvidenceLinked, Severity.Info, f.Path,
                $"File linked as evidence to {inv.CaseNo}. Baseline SHA-256 at link time: {f.BaselineHash ?? "none"}.");
            AppEvents.RaiseInvestigations();
        }
        return n > 0;
    }

    public static void UnlinkFile(long invId, InvestigationFile link)
    {
        var inv = Get(invId)!;
        using (var c = Database.Open())
            Database.Exec(c, "DELETE FROM investigation_files WHERE id=$id;", ("$id", link.Id));
        AuditService.Log(EventTypes.EvidenceUnlinked, Severity.Info, link.Path, $"File unlinked from {inv.CaseNo}.");
        AppEvents.RaiseInvestigations();
    }

    public static List<InvestigationFile> GetFiles(long invId)
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM investigation_files WHERE investigation_id=$i ORDER BY id;", ("$i", invId));
        using var r = cmd.ExecuteReader();
        var list = new List<InvestigationFile>();
        while (r.Read())
            list.Add(new InvestigationFile
            {
                Id = r.Long("id"), InvestigationId = r.Long("investigation_id"), FileId = r.LongN("file_id"),
                Path = r.Str("path")!, BaselineHash = r.Str("baseline_hash"), LinkedUtc = r.TimeN("linked_utc")!.Value,
            });
        return list;
    }

    // ------------------------------------------------------------- audit events

    public static bool LinkEvent(long invId, long auditId)
    {
        using var c = Database.Open();
        var n = Database.Exec(c,
            "INSERT OR IGNORE INTO investigation_events(investigation_id,audit_id,linked_utc) VALUES($i,$a,$t);",
            ("$i", invId), ("$a", auditId), ("$t", Time.ToDb(DateTime.UtcNow)));
        if (n > 0) AppEvents.RaiseInvestigations();
        return n > 0;
    }

    /// <summary>
    /// Activity-to-Investigation: sends an audit entry (alert) into a case. The event is linked and,
    /// if the event concerns a protected file, that file is linked as evidence too.
    /// </summary>
    public static string SendToInvestigation(long invId, AuditEntry e)
    {
        var inv = Get(invId)!;
        bool ev = LinkEvent(invId, e.Id);
        bool file = false;
        if (e.Path != null && VaultService.GetByPath(e.Path) is { } vf) file = LinkFile(invId, vf);
        if (ev)
            AuditService.Log(EventTypes.EvidenceLinked, Severity.Info, e.Path, $"Audit event #{e.Id} ({e.EventType}) linked to {inv.CaseNo}.");
        return $"Event #{e.Id} {(ev ? "linked to" : "was already in")} {inv.CaseNo}." +
               (file ? " The related protected file was also linked as evidence." : "");
    }

    public static void UnlinkEvent(long invId, long auditId)
    {
        using (var c = Database.Open())
            Database.Exec(c, "DELETE FROM investigation_events WHERE investigation_id=$i AND audit_id=$a;", ("$i", invId), ("$a", auditId));
        AppEvents.RaiseInvestigations();
    }

    /// <summary>
    /// Links every recorded file-activity event for the case's evidence files — including events
    /// recorded under earlier (or later) names of a file, found by following its RENAMED chain.
    /// </summary>
    public static int AutoLinkEvents(long invId)
    {
        var inv = Get(invId)!;

        // 1. Every path the evidence files are known by: link-time path + current vault path.
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in GetFiles(invId))
        {
            paths.Add(f.Path);
            if (f.FileId is { } id && VaultService.Get(id) is { } vf) paths.Add(vf.Path);
        }

        // 2. Follow renames in both directions until no new names are found.
        var renames = AuditService.Query(new AuditFilter { EventType = EventTypes.Renamed, Limit = 100000 })
            .Where(r => r.Path != null && r.OldPath != null).ToList();
        for (bool grew = true; grew;)
        {
            grew = false;
            foreach (var r in renames)
            {
                if (paths.Contains(r.Path!) && paths.Add(r.OldPath!)) grew = true;
                if (paths.Contains(r.OldPath!) && paths.Add(r.Path!)) grew = true;
            }
        }

        // 3. Link all file-activity events on any of those names.
        var ids = AuditService.Query(new AuditFilter { EventTypes = EventTypes.FileActivity, Limit = 100000 })
            .Where(e => (e.Path != null && paths.Contains(e.Path)) || (e.OldPath != null && paths.Contains(e.OldPath)))
            .Select(e => e.Id).ToList();
        int n = 0;
        var now = Time.ToDb(DateTime.UtcNow);
        using (var c = Database.Open())
        {
            foreach (var id in ids)
                n += Database.Exec(c, "INSERT OR IGNORE INTO investigation_events(investigation_id,audit_id,linked_utc) VALUES($i,$a,$t);",
                    ("$i", invId), ("$a", id), ("$t", now));
        }
        if (n > 0)
        {
            AuditService.Log(EventTypes.EvidenceLinked, Severity.Info, null, $"{n} related file-activity event(s) auto-linked to {inv.CaseNo}.");
            AppEvents.RaiseInvestigations();
        }
        return n;
    }

    public static List<AuditEntry> GetEvents(long invId) =>
        AuditService.Query(new AuditFilter { InvestigationId = invId, Ascending = true, Limit = 100000 });

    // ------------------------------------------------------------- notes

    public static void AddNote(long invId, string note, string? author)
    {
        var inv = Get(invId)!;
        using (var c = Database.Open())
            Database.Exec(c, "INSERT INTO investigation_notes(investigation_id,ts_utc,author,note) VALUES($i,$t,$a,$n);",
                ("$i", invId), ("$t", Time.ToDb(DateTime.UtcNow)), ("$a", author), ("$n", note.Trim()));
        AuditService.Log(EventTypes.NoteAdded, Severity.Info, null, $"Analyst note added to {inv.CaseNo}.");
        AppEvents.RaiseInvestigations();
    }

    public static List<InvestigationNote> GetNotes(long invId)
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM investigation_notes WHERE investigation_id=$i ORDER BY id;", ("$i", invId));
        using var r = cmd.ExecuteReader();
        var list = new List<InvestigationNote>();
        while (r.Read())
            list.Add(new InvestigationNote
            {
                Id = r.Long("id"), InvestigationId = r.Long("investigation_id"), TimestampUtc = r.TimeN("ts_utc")!.Value,
                Author = r.Str("author"), Note = r.Str("note")!,
            });
        return list;
    }

    // ------------------------------------------------------------- evidence preservation

    /// <summary>
    /// Copies the file into the case's evidence store, verifies the copy's SHA-256 equals the source,
    /// and marks the copy read-only. Analysis can then be done on a copy while the original is untouched.
    /// </summary>
    public static EvidenceCopy PreserveCopy(long invId, string sourcePath)
    {
        var inv = Get(invId)!;
        if (!File.Exists(sourcePath)) throw new FileNotFoundException("Source file not found.", sourcePath);

        var dir = Path.Combine(Database.EvidenceDirectory, inv.CaseNo);
        Directory.CreateDirectory(dir);
        var dest = Path.Combine(dir, $"{DateTime.Now:yyyyMMdd_HHmmss}_{Path.GetFileName(sourcePath)}");

        var srcHash = HashService.ComputeFileHashWithRetry(sourcePath);
        File.Copy(sourcePath, dest, overwrite: false);
        var copyHash = HashService.ComputeFileHash(dest);
        File.SetAttributes(dest, File.GetAttributes(dest) | FileAttributes.ReadOnly);
        bool ok = string.Equals(srcHash, copyHash, StringComparison.OrdinalIgnoreCase);
        var now = DateTime.UtcNow;

        long id;
        using (var c = Database.Open())
            id = Database.Insert(c,
                "INSERT INTO evidence_copies(investigation_id,source_path,copy_path,source_hash,copy_hash,verified,ts_utc) VALUES($i,$s,$d,$sh,$ch,$v,$t);",
                ("$i", invId), ("$s", sourcePath), ("$d", dest), ("$sh", srcHash), ("$ch", copyHash), ("$v", ok ? 1 : 0), ("$t", Time.ToDb(now)));

        AuditService.Log(EventTypes.EvidencePreserved, ok ? Severity.Info : Severity.Critical, sourcePath,
            ok ? $"Evidence copy preserved for {inv.CaseNo} (read-only). SHA-256 verified: {srcHash}."
               : $"Evidence copy for {inv.CaseNo} FAILED verification. Source {srcHash} vs copy {copyHash}.");
        AppEvents.RaiseInvestigations();
        return new EvidenceCopy
        {
            Id = id, InvestigationId = invId, SourcePath = sourcePath, CopyPath = dest,
            SourceHash = srcHash, CopyHash = copyHash, Verified = ok, TimestampUtc = now,
        };
    }

    public static List<EvidenceCopy> GetCopies(long invId)
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM evidence_copies WHERE investigation_id=$i ORDER BY id;", ("$i", invId));
        using var r = cmd.ExecuteReader();
        var list = new List<EvidenceCopy>();
        while (r.Read())
            list.Add(new EvidenceCopy
            {
                Id = r.Long("id"), InvestigationId = r.Long("investigation_id"), SourcePath = r.Str("source_path")!,
                CopyPath = r.Str("copy_path")!, SourceHash = r.Str("source_hash")!, CopyHash = r.Str("copy_hash")!,
                Verified = r.Long("verified") == 1, TimestampUtc = r.TimeN("ts_utc")!.Value,
            });
        return list;
    }

    private static Investigation ReadInv(SqliteDataReader r) => new()
    {
        Id = r.Long("id"),
        CaseNo = r.Str("case_no")!,
        Title = r.Str("title")!,
        Description = r.Str("description"),
        Analyst = r.Str("analyst"),
        Status = r.Str("status")!,
        CreatedUtc = r.TimeN("created_utc")!.Value,
        ClosedUtc = r.TimeN("closed_utc"),
    };
}
