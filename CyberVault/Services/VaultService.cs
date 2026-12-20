using CyberVault.Data;
using CyberVault.Models;
using Microsoft.Data.Sqlite;

namespace CyberVault.Services;

/// <summary>Protected files ("the vault"): selection, metadata, SHA-256 baselines and integrity checks.</summary>
public static class VaultService
{
    // ---------------------------------------------------------------- selection

    /// <summary>Adds a file to the vault. Returns the vault record and whether it was already there.</summary>
    public static (VaultFile File, bool AlreadyExisted) AddFile(string path, bool createBaseline, bool log = true)
    {
        path = Path.GetFullPath(path);
        var existing = GetByPath(path);
        if (existing != null) return (existing, true);

        var m = FileMetadataService.Read(path);
        using (var c = Database.Open())
        {
            Database.Exec(c,
                "INSERT INTO vault_files(path,name,size,created_utc,modified_utc,accessed_utc,attributes,owner,added_utc,status) " +
                "VALUES($p,$n,$s,$cr,$mo,$ac,$at,$ow,$add,$st);",
                ("$p", m.Path), ("$n", m.Name), ("$s", m.Size), ("$cr", Time.ToDb(m.CreatedUtc)),
                ("$mo", Time.ToDb(m.ModifiedUtc)), ("$ac", Time.ToDb(m.AccessedUtc)), ("$at", m.Attributes),
                ("$ow", m.Owner), ("$add", Time.ToDb(DateTime.UtcNow)), ("$st", FileStatus.NoBaseline));
        }
        var file = GetByPath(path)!;
        if (log)
            AuditService.Log(EventTypes.FileAdded, Severity.Info, file.Path,
                $"Added to vault. Size {FileMetadataService.FormatSize(m.Size)}, owner {m.Owner ?? "unknown"}.");
        if (createBaseline) SetBaseline(file.Id, log);
        AppEvents.RaiseVault();
        return (Get(file.Id)!, false);
    }

    public static (int Added, int Skipped, List<string> Errors) AddFolder(string dir, bool recursive, bool createBaseline,
                                                                         IProgress<string>? progress = null)
    {
        int added = 0, skipped = 0;
        var errors = new List<string>();
        var opts = new EnumerationOptions { RecurseSubdirectories = recursive, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.System };
        foreach (var f in Directory.EnumerateFiles(dir, "*", opts))
        {
            if (IsInternalPath(f)) continue;
            try
            {
                progress?.Report(f);
                var (_, existed) = AddFile(f, createBaseline, log: false);
                if (existed) skipped++; else added++;
            }
            catch (Exception ex) { errors.Add($"{f}: {ex.Message}"); }
        }
        AuditService.Log(EventTypes.FolderAdded, Severity.Info, dir,
            $"Folder added to vault ({(recursive ? "including" : "excluding")} subfolders): {added} file(s) added, {skipped} already present, {errors.Count} error(s)." +
            (createBaseline ? " SHA-256 baselines created." : ""));
        AppEvents.RaiseVault();
        return (added, skipped, errors);
    }

    public static void Remove(long id)
    {
        var f = Get(id);
        if (f == null) return;
        using (var c = Database.Open())
            Database.Exec(c, "DELETE FROM vault_files WHERE id=$id;", ("$id", id));
        AuditService.Log(EventTypes.FileRemoved, Severity.Warning, f.Path,
            $"Removed from vault. Last baseline: {f.BaselineHash ?? "none"}.");
        AppEvents.RaiseVault();
    }

    /// <summary>The application's own data folder is never monitored or added (avoids feedback loops).</summary>
    public static bool IsInternalPath(string path) =>
        !string.IsNullOrEmpty(Database.DataDirectory) &&
        Path.GetFullPath(path).StartsWith(Database.DataDirectory, StringComparison.OrdinalIgnoreCase);

    // ---------------------------------------------------------------- queries

    public static List<VaultFile> GetAll()
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM vault_files ORDER BY name COLLATE NOCASE;");
        using var r = cmd.ExecuteReader();
        var list = new List<VaultFile>();
        while (r.Read()) list.Add(Read(r));
        return list;
    }

    public static VaultFile? Get(long id) => One("SELECT * FROM vault_files WHERE id=$v;", id);

    public static VaultFile? GetByPath(string path) =>
        One("SELECT * FROM vault_files WHERE path=$v COLLATE NOCASE;", Path.GetFullPath(path));

    public static VaultStats Stats()
    {
        var all = GetAll();
        return new VaultStats(all.Count,
            all.Count(f => f.Status == FileStatus.Intact),
            all.Count(f => f.Status == FileStatus.Modified),
            all.Count(f => f.Status == FileStatus.Missing),
            all.Count(f => f.Status == FileStatus.NoBaseline),
            all.Count(f => f.Status == FileStatus.Error));
    }

    public static List<IntegrityCheck> GetChecks(long fileId)
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM integrity_checks WHERE file_id=$id ORDER BY id DESC LIMIT 500;", ("$id", fileId));
        using var r = cmd.ExecuteReader();
        var list = new List<IntegrityCheck>();
        while (r.Read())
            list.Add(new IntegrityCheck
            {
                Id = r.Long("id"), FileId = r.Long("file_id"), Path = r.Str("path")!,
                TimestampUtc = r.TimeN("ts_utc")!.Value, ExpectedHash = r.Str("expected_hash"),
                ActualHash = r.Str("actual_hash"), Result = r.Str("result")!, Trigger = r.Str("trigger_source")!,
            });
        return list;
    }

    // ---------------------------------------------------------------- integrity

    /// <summary>Calculates the SHA-256 of the current content and stores it as the trusted baseline.</summary>
    public static IntegrityResult SetBaseline(long id, bool log = true)
    {
        var f = Get(id) ?? throw new InvalidOperationException("File is not in the vault.");
        if (!File.Exists(f.Path))
            throw new FileNotFoundException("Cannot create a baseline: the file does not exist.", f.Path);

        var hash = HashService.ComputeFileHashWithRetry(f.Path);
        var now = DateTime.UtcNow;
        var old = f.BaselineHash;
        using (var c = Database.Open())
        {
            Database.Exec(c,
                "UPDATE vault_files SET baseline_hash=$h, baseline_utc=$t, last_hash=$h, last_check_utc=$t, status=$st WHERE id=$id;",
                ("$h", hash), ("$t", Time.ToDb(now)), ("$st", FileStatus.Intact), ("$id", id));
            InsertCheck(c, f, now, old, hash, old == null ? "BASELINE_CREATED" : "BASELINE_UPDATED", "Analyst");
        }
        UpdateMetadata(id);

        if (log)
        {
            if (old == null)
                AuditService.Log(EventTypes.BaselineSet, Severity.Info, f.Path, $"SHA-256 baseline created: {hash}");
            else
                AuditService.Log(EventTypes.BaselineUpdated, Severity.Warning, f.Path,
                    $"Baseline replaced by analyst. Old: {old}  New: {hash}");
        }
        AppEvents.RaiseVault();
        return new IntegrityResult { File = Get(id), Result = "BASELINE", ExpectedHash = old, ActualHash = hash, Message = "Baseline saved." };
    }

    /// <summary>
    /// Re-calculates SHA-256 and compares it with the saved baseline. A mismatch shows the content
    /// differs from the baseline; it does not show who changed it or why.
    /// </summary>
    public static IntegrityResult Verify(long id, string trigger, string source = Sources.App)
    {
        var f = Get(id) ?? throw new InvalidOperationException("File is not in the vault.");
        var now = DateTime.UtcNow;

        if (!File.Exists(f.Path))
        {
            SetStatus(f, FileStatus.Missing, null, now, "MISSING", trigger);
            AuditService.Log(EventTypes.FileMissing, Severity.Critical, f.Path,
                $"Integrity check ({trigger}): protected file not found at its recorded path. It may have been deleted, moved or renamed.", source);
            AppEvents.RaiseVault();
            return new IntegrityResult { File = Get(id), Result = FileStatus.Missing, ExpectedHash = f.BaselineHash, Message = "File not found." };
        }

        string actual;
        try { actual = HashService.ComputeFileHashWithRetry(f.Path); }
        catch (Exception ex)
        {
            SetStatus(f, FileStatus.Error, null, now, "ERROR", trigger);
            AuditService.Log(EventTypes.HashError, Severity.Warning, f.Path, $"Could not read file to hash it ({trigger}): {ex.Message}", source);
            AppEvents.RaiseVault();
            return new IntegrityResult { File = Get(id), Result = FileStatus.Error, ExpectedHash = f.BaselineHash, Message = ex.Message };
        }

        UpdateMetadata(id);

        if (f.BaselineHash == null)
        {
            SetStatus(f, FileStatus.NoBaseline, actual, now, "NO_BASELINE", trigger);
            AppEvents.RaiseVault();
            return new IntegrityResult { File = Get(id), Result = FileStatus.NoBaseline, ActualHash = actual, Message = "No baseline saved yet." };
        }

        bool match = string.Equals(actual, f.BaselineHash, StringComparison.OrdinalIgnoreCase);
        SetStatus(f, match ? FileStatus.Intact : FileStatus.Modified, actual, now, match ? "MATCH" : "MISMATCH", trigger);
        if (match)
            AuditService.Log(EventTypes.IntegrityOk, Severity.Info, f.Path, $"Integrity verified ({trigger}). SHA-256 matches baseline {actual}.", source);
        else
            AuditService.Log(EventTypes.IntegrityMismatch, Severity.Critical, f.Path,
                $"INTEGRITY MISMATCH ({trigger}). Baseline: {f.BaselineHash}  Current: {actual}. File content differs from the baseline.", source);
        AppEvents.RaiseVault();
        return new IntegrityResult
        {
            File = Get(id), Result = match ? FileStatus.Intact : FileStatus.Modified,
            ExpectedHash = f.BaselineHash, ActualHash = actual,
            Message = match ? "Hash matches the baseline." : "Hash does NOT match the baseline.",
        };
    }

    /// <summary>Called by the monitor when a protected file is renamed/moved inside a watched folder.</summary>
    public static void UpdatePath(long id, string newPath)
    {
        using (var c = Database.Open())
            Database.Exec(c, "UPDATE vault_files SET path=$p, name=$n WHERE id=$id;",
                ("$p", Path.GetFullPath(newPath)), ("$n", Path.GetFileName(newPath)), ("$id", id));
        UpdateMetadata(id);
        AppEvents.RaiseVault();
    }

    public static void MarkMissing(long id)
    {
        using (var c = Database.Open())
            Database.Exec(c, "UPDATE vault_files SET status=$st, last_check_utc=$t WHERE id=$id;",
                ("$st", FileStatus.Missing), ("$t", Time.ToDb(DateTime.UtcNow)), ("$id", id));
        AppEvents.RaiseVault();
    }

    public static void UpdateMetadata(long id)
    {
        var f = Get(id);
        if (f == null || !File.Exists(f.Path)) return;
        try
        {
            var m = FileMetadataService.Read(f.Path);
            using var c = Database.Open();
            Database.Exec(c,
                "UPDATE vault_files SET size=$s, created_utc=$cr, modified_utc=$mo, accessed_utc=$ac, attributes=$at, owner=$ow WHERE id=$id;",
                ("$s", m.Size), ("$cr", Time.ToDb(m.CreatedUtc)), ("$mo", Time.ToDb(m.ModifiedUtc)),
                ("$ac", Time.ToDb(m.AccessedUtc)), ("$at", m.Attributes), ("$ow", m.Owner), ("$id", id));
        }
        catch (Exception) { /* metadata is best-effort */ }
    }

    // ---------------------------------------------------------------- helpers

    private static void SetStatus(VaultFile f, string status, string? lastHash, DateTime now, string result, string trigger)
    {
        using var c = Database.Open();
        Database.Exec(c,
            "UPDATE vault_files SET status=$st, last_hash=COALESCE($h,last_hash), last_check_utc=$t WHERE id=$id;",
            ("$st", status), ("$h", lastHash), ("$t", Time.ToDb(now)), ("$id", f.Id));
        InsertCheck(c, f, now, f.BaselineHash, lastHash, result, trigger);
    }

    private static void InsertCheck(SqliteConnection c, VaultFile f, DateTime now, string? expected, string? actual, string result, string trigger) =>
        Database.Exec(c,
            "INSERT INTO integrity_checks(file_id,path,ts_utc,expected_hash,actual_hash,result,trigger_source) VALUES($f,$p,$t,$e,$a,$r,$tr);",
            ("$f", f.Id), ("$p", f.Path), ("$t", Time.ToDb(now)), ("$e", expected), ("$a", actual), ("$r", result), ("$tr", trigger));

    private static VaultFile? One(string sql, object arg)
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, sql, ("$v", arg));
        using var r = cmd.ExecuteReader();
        return r.Read() ? Read(r) : null;
    }

    private static VaultFile Read(SqliteDataReader r) => new()
    {
        Id = r.Long("id"),
        Path = r.Str("path")!,
        Name = r.Str("name")!,
        Size = r.Long("size"),
        CreatedUtc = r.TimeN("created_utc"),
        ModifiedUtc = r.TimeN("modified_utc"),
        AccessedUtc = r.TimeN("accessed_utc"),
        Attributes = r.Str("attributes"),
        Owner = r.Str("owner"),
        AddedUtc = r.TimeN("added_utc") ?? DateTime.UtcNow,
        BaselineHash = r.Str("baseline_hash"),
        BaselineUtc = r.TimeN("baseline_utc"),
        LastHash = r.Str("last_hash"),
        LastCheckUtc = r.TimeN("last_check_utc"),
        Status = r.Str("status")!,
    };
}
