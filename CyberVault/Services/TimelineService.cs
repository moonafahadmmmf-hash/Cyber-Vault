using CyberVault.Models;

namespace CyberVault.Services;

/// <summary>
/// Builds a chronological forensic timeline. Every row carries a "kind" so the analyst can
/// tell observed events apart from file-system metadata (which can be altered) and from
/// inferences made by the application (such as monitoring gaps).
/// </summary>
public static class TimelineService
{
    public static List<TimelineItem> Build(AuditFilter filter, bool includeMetadata, bool detectGaps)
    {
        filter.Ascending = true;
        var items = AuditService.Query(filter).Select(FromAudit).ToList();

        if (includeMetadata) items.AddRange(MetadataItems(filter));
        if (detectGaps) items.AddRange(MonitoringGaps(filter.FromUtc, filter.ToUtc));

        return items.OrderBy(i => i.TimestampUtc).ThenBy(i => i.AuditId ?? long.MaxValue).ToList();
    }

    public static TimelineItem FromAudit(AuditEntry e) => new()
    {
        TimestampUtc = e.TimestampUtc,
        Kind = e.Source switch
        {
            Sources.Monitor => TimelineKinds.Observed,
            Sources.AutoVerify => TimelineKinds.HashCheck,
            _ when e.EventType is EventTypes.IntegrityOk or EventTypes.IntegrityMismatch or EventTypes.FileMissing => TimelineKinds.HashCheck,
            _ => TimelineKinds.AppAction,
        },
        EventType = e.EventType,
        Severity = e.Severity,
        Path = e.OldPath != null ? $"{e.OldPath}  →  {e.Path}" : e.Path,
        Details = e.Details ?? "",
        AuditId = e.Id,
    };

    private static IEnumerable<TimelineItem> MetadataItems(AuditFilter f)
    {
        IEnumerable<VaultFile> files = VaultService.GetAll();
        if (f.InvestigationId.HasValue)
        {
            var paths = InvestigationService.GetFiles(f.InvestigationId.Value)
                .Select(x => x.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var ids = InvestigationService.GetFiles(f.InvestigationId.Value).Where(x => x.FileId.HasValue).Select(x => x.FileId!.Value).ToHashSet();
            files = files.Where(v => ids.Contains(v.Id) || paths.Contains(v.Path));
        }
        if (!string.IsNullOrWhiteSpace(f.PathContains))
            files = files.Where(v => v.Path.Contains(f.PathContains, StringComparison.OrdinalIgnoreCase));

        const string caveat = "Taken from the file system's own timestamp. Timestamps can be changed by software and are not independently verified.";
        foreach (var v in files.Take(500))
        {
            foreach (var (t, type, label) in new[]
                     {
                         (v.CreatedUtc, "FS_CREATED_TIME", "Creation time"),
                         (v.ModifiedUtc, "FS_MODIFIED_TIME", "Last-write time"),
                     })
            {
                if (t is not { } ts) continue;
                if (f.FromUtc.HasValue && ts < f.FromUtc) continue;
                if (f.ToUtc.HasValue && ts > f.ToUtc) continue;
                if (!string.IsNullOrWhiteSpace(f.EventType) && f.EventType != type) continue;
                yield return new TimelineItem
                {
                    TimestampUtc = ts, Kind = TimelineKinds.Metadata, EventType = type,
                    Severity = Severity.Info, Path = v.Path, Details = $"{label} recorded by NTFS. {caveat}",
                };
            }
        }
    }

    /// <summary>Periods between MONITOR_STOPPED and the next MONITOR_STARTED for the same path.</summary>
    private static IEnumerable<TimelineItem> MonitoringGaps(DateTime? from, DateTime? to)
    {
        var events = AuditService.Query(new AuditFilter
        {
            EventTypes = [EventTypes.MonitorStarted, EventTypes.MonitorStopped],
            Ascending = true, Limit = 100000,
        });
        var stoppedAt = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in events)
        {
            if (e.Path == null) continue;
            if (e.EventType == EventTypes.MonitorStopped) stoppedAt[e.Path] = e.TimestampUtc;
            else if (stoppedAt.Remove(e.Path, out var stop))
            {
                if (from.HasValue && e.TimestampUtc < from) continue;
                if (to.HasValue && stop > to) continue;
                yield return Gap(e.Path, stop, e.TimestampUtc, ended: true);
            }
        }
        var targets = MonitorService.GetTargets().Select(t => t.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var (path, stop) in stoppedAt) // still stopped now (only for targets that still exist)
        {
            if (!targets.Contains(path) || (to.HasValue && stop > to)) continue;
            yield return Gap(path, stop, DateTime.UtcNow, ended: false);
        }
    }

    private static TimelineItem Gap(string path, DateTime start, DateTime end, bool ended) => new()
    {
        TimestampUtc = start,
        Kind = TimelineKinds.Inferred,
        EventType = "MONITORING_GAP",
        Severity = Severity.Warning,
        Path = path,
        Details = $"No monitoring for {Data.Time.Duration(end - start)} ({Data.Time.Local(start)} → {(ended ? Data.Time.Local(end) : "still stopped")}). " +
                  "File activity during this period would not be recorded; only hash comparison can reveal content changes.",
    };
}
