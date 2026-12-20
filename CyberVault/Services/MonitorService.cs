using System.Collections.Concurrent;
using CyberVault.Data;
using CyberVault.Models;
using Microsoft.Data.Sqlite;

namespace CyberVault.Services;

/// <summary>
/// Real-time file activity monitoring.
///
/// OS concepts demonstrated:
///  * FileSystemWatcher wraps the Windows API ReadDirectoryChangesW: the OS kernel notifies us
///    of create / change / rename / delete operations inside a directory.
///  * Producer / consumer: watcher callbacks run on thread-pool threads (producers) and only
///    enqueue a small record into a thread-safe BlockingCollection. One dedicated background
///    worker thread (consumer) does the slow work: hashing, database writes, alerts. This keeps
///    the OS notification buffer drained quickly and the GUI thread responsive.
///  * Debouncing: a single "Save" usually raises several Changed notifications, so changes are
///    coalesced per path for a short quiet period before they are logged and hash-verified.
/// </summary>
public static class MonitorService
{
    private sealed record RawEvent(string Kind, string Path, string? OldPath, string? Error, long TargetId, DateTime Utc);

    private static readonly Dictionary<long, FileSystemWatcher> Watchers = new();
    private static readonly object WatchersLock = new();
    private static readonly BlockingCollection<RawEvent> Queue = new(new ConcurrentQueue<RawEvent>());
    private static readonly Dictionary<string, DateTime> PendingChanges = new(StringComparer.OrdinalIgnoreCase);
    private static readonly TimeSpan Debounce = TimeSpan.FromMilliseconds(900);
    private static Thread? _worker;
    private static long _eventsReceived;

    public static long EventsReceived => Interlocked.Read(ref _eventsReceived);

    public static int ActiveCount { get { lock (WatchersLock) return Watchers.Count; } }

    public static bool IsActive(long targetId) { lock (WatchersLock) return Watchers.ContainsKey(targetId); }

    /// <summary>Starts the consumer thread and resumes every target that was active when the app last closed.</summary>
    public static void Initialize()
    {
        if (_worker != null) return;
        _worker = new Thread(WorkerLoop) { IsBackground = true, Name = "CyberVault-Monitor-Worker" };
        _worker.Start();

        foreach (var t in GetTargets().Where(t => t.Enabled))
        {
            try { Start(t.Id, resumed: true); }
            catch (Exception ex)
            {
                AuditService.Log(EventTypes.MonitorError, Severity.Warning, t.Path,
                    $"Could not resume monitoring: {ex.Message}", Sources.System);
            }
        }
    }

    /// <summary>Stops all watchers (keeping their enabled flag so they resume next launch) and drains the queue.</summary>
    public static void Shutdown()
    {
        List<long> ids;
        lock (WatchersLock) ids = Watchers.Keys.ToList();
        foreach (var id in ids) Stop(id, "Application closing", persist: false);
        Queue.CompleteAdding();
        _worker?.Join(TimeSpan.FromSeconds(5));
    }

    // ------------------------------------------------------------- targets

    public static List<MonitorTarget> GetTargets()
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM monitor_targets ORDER BY path COLLATE NOCASE;");
        using var r = cmd.ExecuteReader();
        var list = new List<MonitorTarget>();
        while (r.Read()) list.Add(ReadTarget(r));
        return list;
    }

    public static MonitorTarget? GetTarget(long id)
    {
        using var c = Database.Open();
        using var cmd = Database.Cmd(c, "SELECT * FROM monitor_targets WHERE id=$id;", ("$id", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? ReadTarget(r) : null;
    }

    public static MonitorTarget AddTarget(string path, bool isFile, bool includeSubdirs)
    {
        path = Path.GetFullPath(path);
        if (isFile ? !File.Exists(path) : !Directory.Exists(path))
            throw new FileNotFoundException("Path does not exist.", path);
        if (VaultService.IsInternalPath(path))
            throw new InvalidOperationException("Cyber Vault's own data folder cannot be monitored.");

        using (var c = Database.Open())
            Database.Exec(c,
                "INSERT OR IGNORE INTO monitor_targets(path,is_file,include_subdirs,enabled,added_utc) VALUES($p,$f,$s,0,$t);",
                ("$p", path), ("$f", isFile ? 1 : 0), ("$s", includeSubdirs ? 1 : 0), ("$t", Time.ToDb(DateTime.UtcNow)));
        AppEvents.RaiseMonitors();
        return GetTargets().First(t => string.Equals(t.Path, path, StringComparison.OrdinalIgnoreCase));
    }

    public static void RemoveTarget(long id)
    {
        Stop(id, "Target removed");
        using (var c = Database.Open())
            Database.Exec(c, "DELETE FROM monitor_targets WHERE id=$id;", ("$id", id));
        AppEvents.RaiseMonitors();
    }

    // ------------------------------------------------------------- start / stop

    public static void Start(long id, bool resumed = false)
    {
        var t = GetTarget(id) ?? throw new InvalidOperationException("Unknown monitor target.");
        var dir = t.IsFile ? Path.GetDirectoryName(t.Path)! : t.Path;
        if (!Directory.Exists(dir)) throw new DirectoryNotFoundException($"Folder not found: {dir}");

        lock (WatchersLock)
        {
            if (Watchers.ContainsKey(id)) return;
            var w = new FileSystemWatcher(dir)
            {
                IncludeSubdirectories = !t.IsFile && t.IncludeSubdirs,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite |
                               NotifyFilters.Size | NotifyFilters.CreationTime | NotifyFilters.Attributes |
                               NotifyFilters.Security,
                InternalBufferSize = 64 * 1024, // larger kernel buffer = fewer lost events under bursts
            };
            if (t.IsFile) w.Filter = Path.GetFileName(t.Path);

            // Producers: these callbacks run on thread-pool threads. Keep them tiny.
            w.Created += (_, e) => Enqueue(new("Created", e.FullPath, null, null, id, DateTime.UtcNow));
            w.Changed += (_, e) => Enqueue(new("Changed", e.FullPath, null, null, id, DateTime.UtcNow));
            w.Deleted += (_, e) => Enqueue(new("Deleted", e.FullPath, null, null, id, DateTime.UtcNow));
            w.Renamed += (_, e) => Enqueue(new("Renamed", e.FullPath, e.OldFullPath, null, id, DateTime.UtcNow));
            w.Error += (_, e) => Enqueue(new("Error", dir, null, e.GetException()?.Message ?? "Unknown error", id, DateTime.UtcNow));

            w.EnableRaisingEvents = true;
            Watchers[id] = w;
        }

        using (var c = Database.Open())
            Database.Exec(c, "UPDATE monitor_targets SET enabled=1 WHERE id=$id;", ("$id", id));
        AuditService.Log(EventTypes.MonitorStarted, Severity.Info, t.Path,
            (resumed ? "Monitoring resumed at application start. " : "Monitoring started. ") +
            (t.IsFile ? "Watching a single file." : t.IncludeSubdirs ? "Watching folder and subfolders." : "Watching folder (top level only)."),
            resumed ? Sources.System : Sources.App);
        AppEvents.RaiseMonitors();
    }

    public static void Stop(long id, string reason = "Stopped by analyst", bool persist = true)
    {
        FileSystemWatcher? w;
        lock (WatchersLock)
        {
            if (!Watchers.Remove(id, out w)) return;
        }
        w.EnableRaisingEvents = false;
        w.Dispose();

        var t = GetTarget(id);
        if (persist)
            using (var c = Database.Open())
                Database.Exec(c, "UPDATE monitor_targets SET enabled=0 WHERE id=$id;", ("$id", id));
        AuditService.Log(EventTypes.MonitorStopped, Severity.Info, t?.Path,
            $"Monitoring stopped: {reason}. File activity during the stop period is not recorded.",
            persist ? Sources.App : Sources.System);
        AppEvents.RaiseMonitors();
    }

    private static void Enqueue(RawEvent e)
    {
        Interlocked.Increment(ref _eventsReceived);
        try { Queue.TryAdd(e); } catch (InvalidOperationException) { /* shutting down */ }
    }

    // ------------------------------------------------------------- consumer thread

    private static void WorkerLoop()
    {
        while (!Queue.IsCompleted)
        {
            try
            {
                if (Queue.TryTake(out var ev, 200)) Handle(ev);
                FlushPendingChanges(force: false);
            }
            catch (Exception ex)
            {
                try { AuditService.Log(EventTypes.MonitorError, Severity.Warning, null, $"Monitor worker error: {ex.Message}", Sources.System); }
                catch { /* never let the worker die */ }
            }
        }
        try { FlushPendingChanges(force: true); } catch { }
    }

    private static void Handle(RawEvent ev)
    {
        if (ev.Kind != "Error" && (VaultService.IsInternalPath(ev.Path) || IsInternalTemp(ev.Path))) return;

        switch (ev.Kind)
        {
            case "Changed":
                if (Directory.Exists(ev.Path)) return; // folder timestamp churn, not interesting
                PendingChanges[ev.Path] = ev.Utc + Debounce;
                break;

            case "Created":
            {
                bool isDir = Directory.Exists(ev.Path);
                var vf = isDir ? null : VaultService.GetByPath(ev.Path);
                if (vf != null)
                {
                    AuditService.Log(EventTypes.Created, Severity.Warning, ev.Path,
                        "A file re-appeared at the path of a protected file. Verifying its content against the baseline.", Sources.Monitor);
                    VaultService.Verify(vf.Id, "Monitor: file re-created", Sources.AutoVerify);
                }
                else
                {
                    AuditService.Log(EventTypes.Created, Severity.Info, ev.Path, isDir ? "Directory created." : "File created.", Sources.Monitor);
                }
                break;
            }

            case "Deleted":
            {
                PendingChanges.Remove(ev.Path);
                var vf = VaultService.GetByPath(ev.Path);
                if (vf != null)
                {
                    VaultService.MarkMissing(vf.Id);
                    AuditService.Log(EventTypes.Deleted, Severity.Critical, ev.Path,
                        $"PROTECTED FILE DELETED. Last baseline SHA-256: {vf.BaselineHash ?? "none"}.", Sources.Monitor);
                }
                else
                {
                    AuditService.Log(EventTypes.Deleted, Severity.Warning, ev.Path, "File or directory deleted.", Sources.Monitor);
                }
                break;
            }

            case "Renamed":
            {
                if (ev.OldPath != null && PendingChanges.Remove(ev.OldPath)) PendingChanges[ev.Path] = ev.Utc + Debounce;
                var vf = ev.OldPath == null ? null : VaultService.GetByPath(ev.OldPath);
                if (vf != null)
                {
                    VaultService.UpdatePath(vf.Id, ev.Path);
                    AuditService.Log(EventTypes.Renamed, Severity.Warning, ev.Path,
                        $"Protected file renamed/moved from '{Path.GetFileName(ev.OldPath)}' to '{Path.GetFileName(ev.Path)}'. Vault record updated to follow the file.",
                        Sources.Monitor, ev.OldPath);
                    VaultService.Verify(vf.Id, "Monitor: after rename", Sources.AutoVerify);
                }
                else if (VaultService.GetByPath(ev.Path) is { } replaced)
                {
                    // Many editors save "atomically": write a temp file, delete the original, rename temp -> original.
                    AuditService.Log(EventTypes.Renamed, Severity.Warning, ev.Path,
                        $"Another file was renamed onto a protected file's path (from '{Path.GetFileName(ev.OldPath)}'). The protected file was replaced; verifying content.",
                        Sources.Monitor, ev.OldPath);
                    VaultService.Verify(replaced.Id, "Monitor: file replaced", Sources.AutoVerify);
                }
                else
                {
                    AuditService.Log(EventTypes.Renamed, Severity.Info, ev.Path,
                        $"Renamed from '{Path.GetFileName(ev.OldPath)}'.", Sources.Monitor, ev.OldPath);
                }
                break;
            }

            case "Error":
                AuditService.Log(EventTypes.MonitorError, Severity.Warning, ev.Path,
                    $"Watcher error: {ev.Error}. Some events may have been missed (e.g. notification buffer overflow). Run 'Verify All' to re-check integrity.",
                    Sources.Monitor);
                break;
        }
    }

    /// <summary>Logs each coalesced modification once, then auto-verifies protected files.</summary>
    private static void FlushPendingChanges(bool force)
    {
        if (PendingChanges.Count == 0) return;
        var now = DateTime.UtcNow;
        var due = PendingChanges.Where(p => force || p.Value <= now).Select(p => p.Key).ToList();
        foreach (var path in due)
        {
            PendingChanges.Remove(path);
            var vf = VaultService.GetByPath(path);
            if (vf == null)
            {
                AuditService.Log(EventTypes.Modified, Severity.Info, path, "File content or attributes changed.", Sources.Monitor);
                continue;
            }
            AuditService.Log(EventTypes.Modified, Severity.Warning, path,
                "Protected file changed (content, size or attributes). Running automatic SHA-256 verification.", Sources.Monitor);
            if (vf.BaselineHash != null && File.Exists(path))
                VaultService.Verify(vf.Id, "Monitor: auto-verify after change", Sources.AutoVerify);
        }
    }

    /// <summary>SQLite journal files etc. would only add noise.</summary>
    private static bool IsInternalTemp(string path)
    {
        var name = Path.GetFileName(path);
        return name.EndsWith(".db-wal", StringComparison.OrdinalIgnoreCase) ||
               name.EndsWith(".db-shm", StringComparison.OrdinalIgnoreCase) ||
               name.EndsWith(".db-journal", StringComparison.OrdinalIgnoreCase);
    }

    private static MonitorTarget ReadTarget(SqliteDataReader r) => new()
    {
        Id = r.Long("id"),
        Path = r.Str("path")!,
        IsFile = r.Long("is_file") == 1,
        IncludeSubdirs = r.Long("include_subdirs") == 1,
        Enabled = r.Long("enabled") == 1,
        AddedUtc = r.TimeN("added_utc") ?? DateTime.UtcNow,
    };
}
