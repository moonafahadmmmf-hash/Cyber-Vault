namespace CyberVault.Models;

/// <summary>Integrity status of a protected (vault) file.</summary>
public static class FileStatus
{
    public const string NoBaseline = "No Baseline";
    public const string Intact = "Intact";
    public const string Modified = "Modified";
    public const string Missing = "Missing";
    public const string Error = "Error";
}

public static class Severity
{
    public const string Info = "Info";
    public const string Warning = "Warning";
    public const string Critical = "Critical";
    public static readonly string[] All = [Info, Warning, Critical];
}

/// <summary>Who/what produced an audit entry.</summary>
public static class Sources
{
    public const string App = "App";             // action taken by the user in the GUI
    public const string Monitor = "Monitor";     // OS file-system notification (FileSystemWatcher)
    public const string AutoVerify = "Auto-Verify"; // automatic hash check after a detected change
    public const string System = "System";       // application lifecycle
    public static readonly string[] All = [App, Monitor, AutoVerify, System];
}

public static class EventTypes
{
    // File security / integrity
    public const string FileAdded = "FILE_ADDED";
    public const string FolderAdded = "FOLDER_ADDED";
    public const string FileRemoved = "FILE_REMOVED";
    public const string BaselineSet = "BASELINE_SET";
    public const string BaselineUpdated = "BASELINE_UPDATED";
    public const string IntegrityOk = "INTEGRITY_OK";
    public const string IntegrityMismatch = "INTEGRITY_MISMATCH";
    public const string FileMissing = "FILE_MISSING";
    public const string HashError = "HASH_ERROR";

    // OS file-system events
    public const string Created = "CREATED";
    public const string Modified = "MODIFIED";
    public const string Renamed = "RENAMED";
    public const string Deleted = "DELETED";

    // Monitoring lifecycle
    public const string MonitorStarted = "MONITOR_STARTED";
    public const string MonitorStopped = "MONITOR_STOPPED";
    public const string MonitorError = "MONITOR_ERROR";

    // Investigation & reporting
    public const string InvestigationCreated = "INVESTIGATION_CREATED";
    public const string InvestigationStatus = "INVESTIGATION_STATUS";
    public const string EvidenceLinked = "EVIDENCE_LINKED";
    public const string EvidenceUnlinked = "EVIDENCE_UNLINKED";
    public const string EvidencePreserved = "EVIDENCE_PRESERVED";
    public const string NoteAdded = "NOTE_ADDED";
    public const string ReportGenerated = "REPORT_GENERATED";
    public const string LogVerified = "LOG_CHAIN_VERIFIED";
    public const string AppStarted = "APP_STARTED";
    public const string AppClosed = "APP_CLOSED";

    /// <summary>Event types that describe something happening to a file (used for auto-linking evidence).</summary>
    public static readonly string[] FileActivity =
    [
        FileAdded, BaselineSet, BaselineUpdated, IntegrityOk, IntegrityMismatch, FileMissing, HashError,
        Created, Modified, Renamed, Deleted, EvidencePreserved
    ];
}

public sealed class VaultFile
{
    public long Id { get; set; }
    public string Path { get; set; } = "";
    public string Name { get; set; } = "";
    public long Size { get; set; }
    public DateTime? CreatedUtc { get; set; }
    public DateTime? ModifiedUtc { get; set; }
    public DateTime? AccessedUtc { get; set; }
    public string? Attributes { get; set; }
    public string? Owner { get; set; }
    public DateTime AddedUtc { get; set; }
    public string? BaselineHash { get; set; }
    public DateTime? BaselineUtc { get; set; }
    public string? LastHash { get; set; }
    public DateTime? LastCheckUtc { get; set; }
    public string Status { get; set; } = FileStatus.NoBaseline;
    public string Folder => System.IO.Path.GetDirectoryName(Path) ?? "";
}

public sealed class AuditEntry
{
    public long Id { get; set; }
    public string TimestampText { get; set; } = "";
    public DateTime TimestampUtc { get; set; }
    public string EventType { get; set; } = "";
    public string Severity { get; set; } = Models.Severity.Info;
    public string? Path { get; set; }
    public string? OldPath { get; set; }
    public string? Details { get; set; }
    public string Source { get; set; } = Sources.App;
    public string PrevHash { get; set; } = "";
    public string EntryHash { get; set; } = "";
}

public sealed class IntegrityCheck
{
    public long Id { get; set; }
    public long FileId { get; set; }
    public string Path { get; set; } = "";
    public DateTime TimestampUtc { get; set; }
    public string? ExpectedHash { get; set; }
    public string? ActualHash { get; set; }
    public string Result { get; set; } = "";
    public string Trigger { get; set; } = "";
}

public sealed class IntegrityResult
{
    public VaultFile? File { get; init; }
    public string Result { get; init; } = "";
    public string? ExpectedHash { get; init; }
    public string? ActualHash { get; init; }
    public string Message { get; init; } = "";
}

public sealed class MonitorTarget
{
    public long Id { get; set; }
    public string Path { get; set; } = "";
    public bool IsFile { get; set; }
    public bool IncludeSubdirs { get; set; }
    public bool Enabled { get; set; }
    public DateTime AddedUtc { get; set; }
}

public sealed class Investigation
{
    public long Id { get; set; }
    public string CaseNo { get; set; } = "";
    public string Title { get; set; } = "";
    public string? Description { get; set; }
    public string? Analyst { get; set; }
    public string Status { get; set; } = "Open";
    public DateTime CreatedUtc { get; set; }
    public DateTime? ClosedUtc { get; set; }
    public override string ToString() => $"{CaseNo}  —  {Title}";
}

public sealed class InvestigationFile
{
    public long Id { get; set; }
    public long InvestigationId { get; set; }
    public long? FileId { get; set; }
    public string Path { get; set; } = "";
    public string? BaselineHash { get; set; }
    public DateTime LinkedUtc { get; set; }
}

public sealed class InvestigationNote
{
    public long Id { get; set; }
    public long InvestigationId { get; set; }
    public DateTime TimestampUtc { get; set; }
    public string? Author { get; set; }
    public string Note { get; set; } = "";
}

public sealed class EvidenceCopy
{
    public long Id { get; set; }
    public long InvestigationId { get; set; }
    public string SourcePath { get; set; } = "";
    public string CopyPath { get; set; } = "";
    public string SourceHash { get; set; } = "";
    public string CopyHash { get; set; } = "";
    public bool Verified { get; set; }
    public DateTime TimestampUtc { get; set; }
}

/// <summary>Kind of a timeline row: separates observed facts from metadata and inferences.</summary>
public static class TimelineKinds
{
    public const string Observed = "Observed (OS event)";
    public const string HashCheck = "Observed (hash check)";
    public const string AppAction = "App / analyst action";
    public const string Metadata = "File-system metadata";
    public const string Inferred = "Inferred";
}

public sealed class TimelineItem
{
    public DateTime TimestampUtc { get; set; }
    public string Kind { get; set; } = "";
    public string EventType { get; set; } = "";
    public string Severity { get; set; } = Models.Severity.Info;
    public string? Path { get; set; }
    public string Details { get; set; } = "";
    public long? AuditId { get; set; }
}

public sealed class AuditFilter
{
    public DateTime? FromUtc { get; set; }
    public DateTime? ToUtc { get; set; }
    public string? EventType { get; set; }
    public string[]? EventTypes { get; set; }
    public string? Severity { get; set; }
    public string? Source { get; set; }
    public string? PathContains { get; set; }
    public long? InvestigationId { get; set; }
    public bool Ascending { get; set; }
    public int Limit { get; set; } = 5000;
}

public sealed record ChainResult(bool Valid, int Checked, long? BrokenAtId, string Message);

public sealed record VaultStats(int Total, int Intact, int Modified, int Missing, int NoBaseline, int Errors);
