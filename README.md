# 🔐 Cyber Vault

An OS-based file security and digital forensics investigation platform built as a Windows Forms desktop app (C#, .NET 10, SQLite).

**Workflow:** DETECT → VERIFY → MONITOR → INVESTIGATE → REPORT

## Screenshots

Taken with demo files. Grey blocks hide the computer name, user name and personal folder path.

| | |
|---|---|
| **Dashboard**<br>![Dashboard](docs/screenshots/01-dashboard.png) | **File Security**<br>![File Security](docs/screenshots/02-file-security.png) |
| **Integrity Checker**<br>![Integrity Checker](docs/screenshots/03-integrity-checker.png) | **Activity Monitor**<br>![Activity Monitor](docs/screenshots/04-activity-monitor.png) |
| **Audit Logs**<br>![Audit Logs](docs/screenshots/05-audit-logs.png) | **Investigation**<br>![Investigation](docs/screenshots/06-investigation.png) |
| **Forensic Timeline**<br>![Forensic Timeline](docs/screenshots/07-forensic-timeline.png) | **Evidence Reports**<br>![Evidence Reports](docs/screenshots/08-evidence-reports.png) |

**Generated evidence report (first sections):**

![Generated evidence report](docs/screenshots/09-evidence-report.png)

## How to run

**Visual Studio 2026:** open `CyberVault.slnx` and press **F5**.

**Command line:**
```powershell
dotnet run --project CyberVault
```

The database (`cybervault.db`) and preserved evidence are stored in the `VaultData` folder next to the exe (`CyberVault\bin\Debug\net10.0-windows\VaultData`). To use a different folder:
```powershell
dotnet run --project CyberVault -- --data "D:\CyberVaultData"
```

## Modules

| Sidebar screen | What it does | OS concept |
|---|---|---|
| Dashboard | Live counts, recent alerts, Verify All, log-integrity check | — |
| File Security | Add files/folders, view OS metadata (size, timestamps, attributes, NTFS owner) | File system, metadata, ACLs |
| Integrity Checker | SHA-256 baseline, verify, check history, hash any file | File I/O, hashing |
| Activity Monitor | Real-time create/modify/rename/delete detection, live feed | `FileSystemWatcher` (`ReadDirectoryChangesW`), threads, producer–consumer queue |
| Audit Logs | Filterable log, CSV export, **hash-chained** (tampering is detectable) | Persistence, synchronization (lock) |
| Investigation | Cases, evidence files, linked events, read-only verified evidence copies, notes | Access control (read-only attribute) |
| Forensic Timeline | Chronological events + visual time strip; separates *observed* vs *metadata* vs *inferred* (monitoring gaps) | — |
| Evidence Reports | HTML report (Print → Save as PDF), sealed with a `.sha256` file; verify a report later | — |

**Signature feature (Activity-to-Investigation):** any alert on the Dashboard, Activity Monitor or Audit Logs can be double-clicked, or sent with **Send to Investigation**, into a case. The related protected file is linked automatically, and **Auto-link** follows renames to collect the file's full history.

## Demo script (for the instructor)

1. **File Security** → *Add Files…* → choose `Important_Document.pdf` (baseline is created automatically) → *Monitor Its Folder*.
2. Open that file in another program, change it and save. **Activity Monitor** shows `MODIFIED`, followed automatically by a red `INTEGRITY_MISMATCH`.
3. **Integrity Checker** → *Verify Selected*: the baseline and current hash are different.
4. **Dashboard** → double-click the mismatch alert → *Open a new investigation*.
5. **Investigation** → *Evidence Files* → *Auto-link Related Events* → *Preserve Evidence Copy* → add a note.
6. **Forensic Timeline** → *View Timeline* for the case.
7. **Evidence Reports** → *Generate Report* → open it. *Verify a Report File…* shows the report is unchanged.
8. Bonus: rename or delete the file and watch the `RENAMED` / `DELETED` alerts. *Verify Audit Log Integrity* shows the hash chain is intact.

## Automated tests

```powershell
dotnet run --project CyberVault.Tests
```

Runs the whole scenario (baseline, modify, rename, delete, investigation, timeline, report, log tampering) in a temporary folder and prints PASS or FAIL for each check. It never touches your real vault data. The checks cover the services; the GUI screens are tested by hand with the demo script above.

## Limitations (stated honestly in the app and the report)

- A hash mismatch shows that the **content changed**. It does not show **who** changed it or whether the change was malicious.
- Events are not recorded while monitoring is stopped or the app is closed. These periods appear as **monitoring gaps** in the timeline. Events can also be lost if the OS notification buffer overflows.
- File-system timestamps can be altered, so they are shown only as supporting metadata.

## Project structure

```
CyberVault/
  Program.cs                 entry point (--data option)
  Data/Database.cs           SQLite schema + helpers, UTC time format
  Models/Models.cs           records and constants
  Services/                  HashService, VaultService, MonitorService, AuditService,
                             InvestigationService, TimelineService, ReportService
  UI/                        Theme, MainForm (sidebar), Dialogs, Views/* (one per module)
CyberVault.Tests/
  Program.cs                 end-to-end checks (console)
```
