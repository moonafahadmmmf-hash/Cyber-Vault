// End-to-end checks for Cyber Vault, grouped like the proposal's "Testing and Evaluation Plan".
// Run with:  dotnet run --project CyberVault.Tests
// Everything happens in a temporary folder that is deleted afterwards; real vault data is never touched.

using CyberVault.Data;
using CyberVault.Models;
using CyberVault.Services;
using Microsoft.Data.Sqlite;

int passed = 0, failed = 0;

var root = Path.Combine(Path.GetTempPath(), "CyberVaultTests_" + Guid.NewGuid().ToString("N")[..8]);
var data = Path.Combine(root, "data");
var work = Path.Combine(root, "work");
Directory.CreateDirectory(work);

try { RunAll(); }
catch (Exception ex)
{
    failed++;
    Report(false, "Unexpected error: " + ex);
}
finally
{
    MonitorService.Shutdown();
    CleanUp();
}

Console.WriteLine();
Console.ForegroundColor = failed == 0 ? ConsoleColor.Green : ConsoleColor.Red;
Console.WriteLine(failed == 0 ? $"ALL TESTS PASSED ({passed} checks)" : $"{failed} CHECK(S) FAILED, {passed} passed");
Console.ResetColor();
return failed == 0 ? 0 : 1;

void RunAll()
{
    Database.Initialize(data);
    MonitorService.Initialize();

    Section("1. Hash consistency");
    var doc = Path.Combine(work, "Important_Document.txt");
    File.WriteAllText(doc, "abc");
    // Published SHA-256 test vector for "abc" (FIPS 180-2).
    Check(HashService.ComputeFileHash(doc) == "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
        "SHA-256 matches the published test value for \"abc\"");
    Check(HashService.ComputeFileHash(doc) == HashService.ComputeFileHash(doc), "Hashing an unchanged file twice gives the same result");

    Section("2. File security and baseline");
    var (file, existed) = VaultService.AddFile(doc, createBaseline: true);
    Check(!existed && file.BaselineHash == HashService.ComputeFileHash(doc), "Adding a file saves its baseline hash");
    Check(file.Status == FileStatus.Intact, "A new file is Intact");
    Check(VaultService.Verify(file.Id, "Test").Result == FileStatus.Intact, "Verifying an unchanged file reports Intact");

    Section("3. Monitoring events and modification detection");
    var target = MonitorService.AddTarget(work, isFile: false, includeSubdirs: true);
    MonitorService.Start(target.Id);
    Check(MonitorService.IsActive(target.Id), "Monitoring starts");

    var other = Path.Combine(work, "new.txt");
    File.WriteAllText(other, "x");
    Check(WaitFor(() => Events(EventTypes.Created).Any(e => Same(e.Path, other))), "CREATED is recorded");

    File.AppendAllText(doc, " tampered");
    Check(WaitFor(() => Events(EventTypes.IntegrityMismatch).Any(e => e.Source == Sources.AutoVerify)),
        "Editing a protected file triggers an automatic INTEGRITY_MISMATCH");
    Thread.Sleep(1500); // allow any late duplicate notification to arrive
    Check(Events(EventTypes.Modified).Count(e => Same(e.Path, doc)) == 1, "One save is logged as one MODIFIED event");
    Check(VaultService.Get(file.Id)!.Status == FileStatus.Modified, "Vault status becomes Modified");

    var renamed = Path.Combine(work, "Important_Document_v2.txt");
    File.Move(doc, renamed);
    Check(WaitFor(() => Events(EventTypes.Renamed).Any(e => Same(e.OldPath, doc) && Same(e.Path, renamed))), "RENAMED records the old and new path");
    Check(WaitFor(() => Same(VaultService.Get(file.Id)!.Path, renamed)), "The vault follows the file to its new name");

    Section("4. Investigation");
    var inv = InvestigationService.Create("Test case", "Automated test", "Tester");
    Check(inv.CaseNo.StartsWith("CV-"), "A case number is assigned");
    InvestigationService.LinkFile(inv.Id, VaultService.Get(file.Id)!);
    InvestigationService.AutoLinkEvents(inv.Id);
    Check(InvestigationService.GetEvents(inv.Id).Any(e => e.EventType == EventTypes.BaselineSet && Same(e.Path, doc)),
        "Auto-link finds history recorded under the file's previous name");
    var copy = InvestigationService.PreserveCopy(inv.Id, renamed);
    Check(copy.Verified && copy.CopyHash == HashService.ComputeFileHash(renamed), "The evidence copy is identical to the original");
    Check(File.GetAttributes(copy.CopyPath).HasFlag(FileAttributes.ReadOnly), "The evidence copy is read-only");
    InvestigationService.AddNote(inv.Id, "Automated analyst note", "Tester");

    Section("5. Error handling");
    Check(VaultService.AddFile(renamed, createBaseline: true).AlreadyExisted, "A duplicate selection is not added twice");
    Check(Throws(() => VaultService.AddFile(Path.Combine(work, "does_not_exist.txt"), true)), "Adding a file that does not exist is refused");
    using (new FileStream(renamed, FileMode.Open, FileAccess.Read, FileShare.None))
        Check(VaultService.Verify(file.Id, "Test").Result == FileStatus.Error, "A file locked by another program is reported as Error");
    File.Delete(renamed);
    Check(WaitFor(() => Events(EventTypes.Deleted).Any(e => Same(e.Path, renamed) && e.Severity == Severity.Critical)),
        "Deleting a protected file raises a Critical alert");
    Check(VaultService.Verify(file.Id, "Test").Result == FileStatus.Missing, "A deleted file is reported as Missing");

    Section("6. Timeline ordering");
    MonitorService.Stop(target.Id);
    Thread.Sleep(1100);
    MonitorService.Start(target.Id);
    var timeline = TimelineService.Build(new AuditFilter { InvestigationId = inv.Id }, includeMetadata: true, detectGaps: true);
    Check(timeline.Count > 1 && timeline.Zip(timeline.Skip(1)).All(p => p.First.TimestampUtc <= p.Second.TimestampUtc),
        "Timeline entries are in chronological order");
    Check(timeline.Any(t => t.EventType == "MONITORING_GAP"), "The period without monitoring is shown as a gap");

    Section("7. Report correctness");
    var report = ReportService.Generate(new ReportOptions { InvestigationId = inv.Id, Analyst = "Tester" }, Path.Combine(root, "reports", "case.html"));
    var html = File.ReadAllText(report.Path);
    Check(html.Contains(inv.CaseNo) && html.Contains(file.BaselineHash!) && html.Contains("Automated analyst note"),
        "The report contains the stored case number, baseline hash and note");
    Check(ReportService.VerifyReport(report.Path).Ok, "An untouched report verifies");
    File.AppendAllText(report.Path, "<!-- edited -->");
    Check(!ReportService.VerifyReport(report.Path).Ok, "An edited report is detected");

    Section("8. Audit persistence and tamper detection");
    MonitorService.Stop(target.Id);
    int before = AuditService.Query(new AuditFilter()).Count;
    SqliteConnection.ClearAllPools();   // close every connection, then reopen the same database
    Database.Initialize(data);
    Check(before > 0 && AuditService.Query(new AuditFilter()).Count == before, $"All {before} audit entries survive reopening the database");
    Check(AuditService.VerifyChain().Valid, "The untouched audit log verifies");

    Sql("UPDATE audit_log SET details = details || ' (forged)' WHERE id = 3;");
    var chain = AuditService.VerifyChain();
    Check(!chain.Valid && chain.BrokenAtId == 3, "An edited audit entry is detected and located");
    Sql("UPDATE audit_log SET details = replace(details, ' (forged)', '') WHERE id = 3;");
    Check(AuditService.VerifyChain().Valid, "Restoring the entry makes the log verify again");
    Sql("DELETE FROM investigation_events WHERE audit_id = 4; DELETE FROM audit_log WHERE id = 4;");
    Check(!AuditService.VerifyChain().Valid, "A deleted audit entry is detected");
}

// ------------------------------------------------------------------ helpers

void Section(string title)
{
    Console.WriteLine();
    Console.ForegroundColor = ConsoleColor.Cyan;
    Console.WriteLine(title);
    Console.ResetColor();
}

void Check(bool ok, string what)
{
    if (ok) passed++; else failed++;
    Report(ok, what);
}

static void Report(bool ok, string what)
{
    Console.ForegroundColor = ok ? ConsoleColor.Green : ConsoleColor.Red;
    Console.Write(ok ? "  PASS  " : "  FAIL  ");
    Console.ResetColor();
    Console.WriteLine(what);
}

// Notifications arrive asynchronously, so poll instead of relying on one fixed delay.
static bool WaitFor(Func<bool> condition, int timeoutMs = 10000)
{
    var end = Environment.TickCount64 + timeoutMs;
    while (Environment.TickCount64 < end)
    {
        if (condition()) return true;
        Thread.Sleep(100);
    }
    return condition();
}

static List<AuditEntry> Events(string type) => AuditService.Query(new AuditFilter { EventType = type });

static bool Same(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

static bool Throws(Action action)
{
    try { action(); return false; }
    catch (Exception) { return true; }
}

static void Sql(string sql)
{
    using var c = Database.Open();
    Database.Exec(c, sql);
}

void CleanUp()
{
    try
    {
        SqliteConnection.ClearAllPools();
        foreach (var f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            File.SetAttributes(f, FileAttributes.Normal); // evidence copies are read-only
        Directory.Delete(root, recursive: true);
    }
    catch (Exception ex) { Console.WriteLine($"Note: could not delete the temporary folder {root}: {ex.Message}"); }
}
