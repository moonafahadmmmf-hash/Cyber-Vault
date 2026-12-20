using System.Net;
using System.Text;
using CyberVault.Data;
using CyberVault.Models;

namespace CyberVault.Services;

public sealed class ReportOptions
{
    public long? InvestigationId { get; set; }   // null = whole-vault report
    public string? Analyst { get; set; }
    public bool RecomputeHashes { get; set; } = true;
    public bool IncludeTimeline { get; set; } = true;
    public bool IncludeMetadataInTimeline { get; set; } = true;
    public bool IncludeNotes { get; set; } = true;
}

public sealed record ReportResult(string Path, string Sha256, string SidecarPath);

/// <summary>
/// Generates a self-contained HTML evidence report (open in any browser, print to PDF).
/// The SHA-256 of the finished report is written to a ".sha256" side file and recorded in the
/// audit log, so later tampering with the report can be detected.
/// </summary>
public static class ReportService
{
    public static ReportResult Generate(ReportOptions o, string outputPath)
    {
        var html = BuildHtml(o);
        Directory.CreateDirectory(Path.GetDirectoryName(outputPath)!);
        File.WriteAllText(outputPath, html, new UTF8Encoding(false));

        var hash = HashService.ComputeFileHash(outputPath);
        var sidecar = outputPath + ".sha256";
        File.WriteAllText(sidecar, $"{hash}  {Path.GetFileName(outputPath)}\r\n");

        var inv = o.InvestigationId is { } id ? InvestigationService.Get(id) : null;
        AuditService.Log(EventTypes.ReportGenerated, Severity.Info, outputPath,
            $"Evidence report generated for {(inv != null ? inv.CaseNo : "entire vault")}. Report SHA-256: {hash}");
        return new ReportResult(outputPath, hash, sidecar);
    }

    /// <summary>Re-hashes a report and compares with its .sha256 side file.</summary>
    public static (bool Ok, string Message) VerifyReport(string reportPath)
    {
        var sidecar = reportPath + ".sha256";
        if (!File.Exists(sidecar)) return (false, "No .sha256 file found next to the report; it cannot be verified.");
        var expected = File.ReadAllText(sidecar).Split(' ', 2)[0].Trim();
        var actual = HashService.ComputeFileHash(reportPath);
        return string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase)
            ? (true, $"Report is unchanged.\n\nSHA-256: {actual}")
            : (false, $"REPORT HAS BEEN MODIFIED since it was generated.\n\nExpected: {expected}\nActual:   {actual}");
    }

    // ----------------------------------------------------------------- HTML

    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    private static string BuildHtml(ReportOptions o)
    {
        var inv = o.InvestigationId is { } invId ? InvestigationService.Get(invId) : null;
        var now = DateTime.UtcNow;

        // Evidence files (with optional fresh hash verification).
        var rows = new List<(string Path, string? Size, string? Modified, string? Owner, string? Baseline, string? BaselineTime, string? Current, string Result)>();
        IEnumerable<(long? FileId, string Path)> fileRefs = inv != null
            ? InvestigationService.GetFiles(inv.Id).Select(f => (f.FileId, f.Path))
            : VaultService.GetAll().Select(f => ((long?)f.Id, f.Path));

        foreach (var (fileId, path) in fileRefs)
        {
            var vf = fileId.HasValue ? VaultService.Get(fileId.Value) : VaultService.GetByPath(path);
            string result;
            string? current = vf?.LastHash;
            if (vf != null && o.RecomputeHashes)
            {
                var r = VaultService.Verify(vf.Id, "Report generation");
                result = r.Result; current = r.ActualHash;
                vf = VaultService.Get(vf.Id);
            }
            else result = vf?.Status ?? (File.Exists(path) ? "Not in vault" : FileStatus.Missing);

            rows.Add((vf?.Path ?? path,
                vf != null ? FileMetadataService.FormatSize(vf.Size) : null,
                vf != null ? Time.Local(vf.ModifiedUtc) : null,
                vf?.Owner, vf?.BaselineHash, vf != null ? Time.Local(vf.BaselineUtc) : null, current, result));
        }

        var events = inv != null
            ? InvestigationService.GetEvents(inv.Id)
            : AuditService.Query(new AuditFilter { Ascending = true, Limit = 500, EventTypes = null })
                .Where(e => e.Severity != Severity.Info).ToList();
        var copies = inv != null ? InvestigationService.GetCopies(inv.Id) : [];
        var notes = inv != null && o.IncludeNotes ? InvestigationService.GetNotes(inv.Id) : [];
        var timeline = o.IncludeTimeline
            ? TimelineService.Build(new AuditFilter { InvestigationId = inv?.Id, Limit = inv != null ? 100000 : 300 },
                o.IncludeMetadataInTimeline, detectGaps: true)
            : [];
        var chain = AuditService.VerifyChain();

        int intact = rows.Count(r => r.Result == FileStatus.Intact);
        int modified = rows.Count(r => r.Result == FileStatus.Modified);
        int missing = rows.Count(r => r.Result == FileStatus.Missing);
        int critical = events.Count(e => e.Severity == Severity.Critical);

        var sb = new StringBuilder();
        sb.Append($$"""
            <!DOCTYPE html>
            <html lang="en"><head><meta charset="utf-8">
            <title>Cyber Vault Evidence Report{{(inv != null ? " — " + E(inv.CaseNo) : "")}}</title>
            <style>
              body{font-family:"Segoe UI",Arial,sans-serif;color:#1b2333;margin:0;background:#eef1f6}
              .page{max-width:1100px;margin:24px auto;background:#fff;padding:40px 48px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
              header{border-bottom:3px solid #0a84c6;padding-bottom:16px;margin-bottom:24px}
              h1{margin:0;font-size:26px;letter-spacing:.5px} h1 span{color:#0a84c6}
              .tag{color:#5b6b84;font-size:13px;margin-top:4px}
              h2{font-size:18px;color:#0a5f8f;border-bottom:1px solid #d5dce8;padding-bottom:6px;margin-top:32px}
              table{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:8px}
              th{background:#13243d;color:#fff;text-align:left;padding:7px 8px;font-weight:600}
              td{padding:6px 8px;border-bottom:1px solid #e3e8f0;vertical-align:top;word-break:break-word}
              tr:nth-child(even) td{background:#f7f9fc}
              .kv td:first-child{width:220px;font-weight:600;color:#40506b;background:#f3f6fa}
              .mono{font-family:Consolas,monospace;font-size:11.5px}
              .b{display:inline-block;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:700;color:#fff}
              .ok{background:#16a34a}.bad{background:#dc2626}.warn{background:#d97706}.info{background:#64748b}
              .cards{display:flex;gap:12px;flex-wrap:wrap}
              .card{flex:1;min-width:140px;border:1px solid #d5dce8;border-radius:8px;padding:12px 14px}
              .card .v{font-size:26px;font-weight:700} .card .l{font-size:12px;color:#5b6b84}
              .note{background:#fff8e6;border-left:4px solid #d97706;padding:10px 14px;font-size:13px}
              .muted{color:#6b7a93;font-size:12px}
              footer{margin-top:36px;border-top:1px solid #d5dce8;padding-top:12px;font-size:11.5px;color:#6b7a93}
              @media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none} }
            </style></head><body><div class="page">
            <header>
              <h1>🔐 CYBER VAULT <span>Evidence Report</span></h1>
              <div class="tag">File Security &amp; Digital Forensics Investigation Platform — Detect · Verify · Monitor · Investigate · Report</div>
            </header>
            """);

        // 1. Report information
        sb.Append("<h2>1. Report Information</h2><table class=\"kv\">");
        void KV(string k, string? v) => sb.Append($"<tr><td>{E(k)}</td><td>{E(v)}</td></tr>");
        KV("Report scope", inv != null ? $"Investigation {inv.CaseNo}" : "Entire vault (all protected files)");
        KV("Generated (local time)", Time.Local(now));
        KV("Generated (UTC)", now.ToString("yyyy-MM-dd HH:mm:ss 'UTC'"));
        KV("Analyst", string.IsNullOrWhiteSpace(o.Analyst) ? inv?.Analyst : o.Analyst);
        KV("Computer / Windows user", $"{Environment.MachineName} / {Environment.UserName}");
        KV("Operating system", Environment.OSVersion.VersionString);
        KV("Application", $"Cyber Vault {typeof(ReportService).Assembly.GetName().Version} (.NET {Environment.Version})");
        KV("Hash algorithm", "SHA-256");
        KV("Hashes re-computed for this report", o.RecomputeHashes ? "Yes (at report generation time)" : "No (last stored values)");
        KV("Audit log hash-chain check", chain.Message);
        sb.Append("</table>");

        // 2. Investigation details
        if (inv != null)
        {
            sb.Append("<h2>2. Investigation Details</h2><table class=\"kv\">");
            KV("Case number", inv.CaseNo);
            KV("Title", inv.Title);
            KV("Status", inv.Status);
            KV("Opened", Time.Local(inv.CreatedUtc));
            if (inv.ClosedUtc.HasValue) KV("Closed", Time.Local(inv.ClosedUtc));
            KV("Lead analyst", inv.Analyst);
            sb.Append($"<tr><td>Description</td><td>{E(inv.Description).Replace("\n", "<br>")}</td></tr></table>");
        }

        // 3. Summary
        sb.Append($"""
            <h2>3. Summary of Findings</h2>
            <div class="cards">
              <div class="card"><div class="v">{rows.Count}</div><div class="l">Evidence files</div></div>
              <div class="card"><div class="v" style="color:#16a34a">{intact}</div><div class="l">Intact (hash matches)</div></div>
              <div class="card"><div class="v" style="color:#dc2626">{modified}</div><div class="l">Modified (hash mismatch)</div></div>
              <div class="card"><div class="v" style="color:#d97706">{missing}</div><div class="l">Missing</div></div>
              <div class="card"><div class="v">{events.Count}</div><div class="l">{(inv != null ? "Linked events" : "Warnings / critical events")}</div></div>
              <div class="card"><div class="v" style="color:#dc2626">{critical}</div><div class="l">Critical events</div></div>
            </div>
            """);
        var findings = new List<string>();
        if (modified > 0) findings.Add($"{modified} file(s) have content that differs from the saved SHA-256 baseline.");
        if (missing > 0) findings.Add($"{missing} file(s) could not be found at their recorded path.");
        if (modified == 0 && missing == 0 && rows.Count > 0) findings.Add("All evidence files match their saved baselines.");
        if (!chain.Valid) findings.Add("WARNING: the audit log hash chain failed verification — recorded events may have been altered.");
        if (findings.Count > 0) sb.Append("<ul>").AppendJoin("", findings.Select(f => $"<li>{E(f)}</li>")).Append("</ul>");

        // 4. Evidence files
        sb.Append("<h2>4. Evidence Files and Integrity Results</h2>");
        if (rows.Count == 0) sb.Append("<p class=\"muted\">No files.</p>");
        else
        {
            sb.Append("<table><tr><th>File</th><th>Size</th><th>Last modified</th><th>Owner</th><th>Baseline SHA-256</th><th>Current SHA-256</th><th>Result</th></tr>");
            foreach (var r in rows)
                sb.Append($"<tr><td>{E(r.Path)}</td><td>{E(r.Size)}</td><td>{E(r.Modified)}</td><td>{E(r.Owner)}</td>" +
                          $"<td class=\"mono\">{E(r.Baseline ?? "none")}<br><span class=\"muted\">{E(r.BaselineTime)}</span></td>" +
                          $"<td class=\"mono\">{E(r.Current ?? "—")}</td><td>{Badge(r.Result)}</td></tr>");
            sb.Append("</table>");
        }

        // 5. Preserved copies
        if (inv != null)
        {
            sb.Append("<h2>5. Preserved Evidence Copies</h2>");
            if (copies.Count == 0) sb.Append("<p class=\"muted\">No evidence copies were preserved for this case.</p>");
            else
            {
                sb.Append("<table><tr><th>Time</th><th>Source</th><th>Read-only copy</th><th>SHA-256</th><th>Verified</th></tr>");
                foreach (var c in copies)
                    sb.Append($"<tr><td>{E(Time.Local(c.TimestampUtc))}</td><td>{E(c.SourcePath)}</td><td>{E(c.CopyPath)}</td>" +
                              $"<td class=\"mono\">{E(c.CopyHash)}</td><td>{(c.Verified ? Badge("Intact", "Copy = source") : Badge("Modified", "MISMATCH"))}</td></tr>");
                sb.Append("</table>");
            }
        }

        // 6. Events
        sb.Append($"<h2>6. {(inv != null ? "Linked Audit Events" : "Security Alerts (warnings and critical)")}</h2>");
        if (events.Count == 0) sb.Append("<p class=\"muted\">No events.</p>");
        else
        {
            sb.Append("<table><tr><th>#</th><th>Time</th><th>Severity</th><th>Event</th><th>Path</th><th>Details</th><th>Source</th></tr>");
            foreach (var e in events)
                sb.Append($"<tr><td>{e.Id}</td><td>{E(Time.Local(e.TimestampUtc))}</td><td>{SevBadge(e.Severity)}</td><td>{E(e.EventType)}</td>" +
                          $"<td>{E(e.OldPath != null ? $"{e.OldPath} → {e.Path}" : e.Path)}</td><td>{E(e.Details)}</td><td>{E(e.Source)}</td></tr>");
            sb.Append("</table>");
        }

        // 7. Timeline
        if (o.IncludeTimeline)
        {
            sb.Append("<h2>7. Forensic Timeline</h2><p class=\"muted\">Kinds: <b>Observed</b> = reported by the OS or a hash check; " +
                      "<b>App / analyst action</b> = performed in Cyber Vault; <b>File-system metadata</b> = NTFS timestamps (can be altered); " +
                      "<b>Inferred</b> = derived by Cyber Vault, not directly observed.</p>");
            if (timeline.Count == 0) sb.Append("<p class=\"muted\">No timeline entries.</p>");
            else
            {
                sb.Append("<table><tr><th>Time</th><th>Kind</th><th>Event</th><th>Path</th><th>Details</th></tr>");
                foreach (var t in timeline)
                    sb.Append($"<tr><td>{E(Time.Local(t.TimestampUtc))}</td><td>{E(t.Kind)}</td><td>{SevBadge(t.Severity, t.EventType)}</td>" +
                              $"<td>{E(t.Path)}</td><td>{E(t.Details)}</td></tr>");
                sb.Append("</table>");
            }
        }

        // 8. Notes
        if (inv != null && o.IncludeNotes)
        {
            sb.Append("<h2>8. Analyst Notes</h2>");
            if (notes.Count == 0) sb.Append("<p class=\"muted\">No notes recorded.</p>");
            else
            {
                sb.Append("<table><tr><th style=\"width:150px\">Time</th><th style=\"width:140px\">Author</th><th>Note</th></tr>");
                foreach (var n in notes)
                    sb.Append($"<tr><td>{E(Time.Local(n.TimestampUtc))}</td><td>{E(n.Author)}</td><td>{E(n.Note).Replace("\n", "<br>")}</td></tr>");
                sb.Append("</table>");
            }
        }

        // 9. Method & limitations
        sb.Append("""
            <h2>9. Methodology and Limitations</h2>
            <div class="note">
            <ul>
              <li><b>Integrity</b> is determined by comparing the SHA-256 hash of the file's current content with a baseline hash saved earlier. A mismatch shows the content differs from the baseline; it does <b>not</b> by itself show who changed it or whether the change was malicious.</li>
              <li><b>Activity monitoring</b> uses Windows file-system change notifications (FileSystemWatcher / ReadDirectoryChangesW). Events are not recorded while monitoring is stopped or the application is closed, and may be lost if the notification buffer overflows. Such periods are shown as monitoring gaps in the timeline.</li>
              <li>A file path and an event timestamp do <b>not</b> identify the person or process responsible for an action. File-system timestamps can be changed by software and are shown only as supporting metadata.</li>
              <li>The audit log is hash-chained: each entry includes the SHA-256 of the previous entry, so alteration or deletion of stored entries can be detected.</li>
              <li>Data was collected with the permissions of the Windows user running Cyber Vault; files that could not be read are reported as errors.</li>
            </ul></div>
            """);

        sb.Append($"""
            <footer>Generated by Cyber Vault on {E(Time.Local(now))}. The SHA-256 hash of this report file is stored in the accompanying
            <span class="mono">.sha256</span> file and in the Cyber Vault audit log, so any later change to this report can be detected.</footer>
            </div></body></html>
            """);
        return sb.ToString();
    }

    private static string Badge(string result, string? text = null)
    {
        var cls = result switch
        {
            FileStatus.Intact => "ok",
            FileStatus.Modified => "bad",
            FileStatus.Missing or FileStatus.Error => "warn",
            _ => "info",
        };
        return $"<span class=\"b {cls}\">{E(text ?? result)}</span>";
    }

    private static string SevBadge(string sev, string? text = null)
    {
        var cls = sev switch { Severity.Critical => "bad", Severity.Warning => "warn", _ => "info" };
        return $"<span class=\"b {cls}\">{E(text ?? sev)}</span>";
    }
}
