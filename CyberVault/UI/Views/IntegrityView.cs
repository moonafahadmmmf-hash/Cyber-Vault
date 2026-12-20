using CyberVault.Data;
using CyberVault.Models;
using CyberVault.Services;

namespace CyberVault.UI.Views;

/// <summary>Module 2 — SHA-256 baselines and integrity verification.</summary>
public sealed class IntegrityView : ViewBase
{
    private readonly DataGridView _files = Theme.Grid(("File", 22), ("Status", 10), ("Baseline SHA-256", 25), ("Current SHA-256", 25), ("Last check", 15));
    private readonly DataGridView _history = Theme.Grid(("Time", 15), ("Trigger", 22), ("Result", 12), ("Expected (baseline)", 25), ("Actual", 25));
    private readonly Label _summary = Theme.Label("", Theme.Muted);

    public IntegrityView() : base("Integrity Checker", "SHA-256 fingerprints prove whether a file's content is exactly the same as when its baseline was taken.")
    {
        var baseline = Theme.Btn("Set / Update Baseline", Theme.Accent);
        var verify = Theme.Btn("Verify Selected", Theme.Green);
        var verifyAll = Theme.Btn("Verify All", Theme.Green);
        var tool = Theme.Btn("Hash Any File…");
        var copy = Theme.Btn("Copy Current Hash");

        baseline.Click += async (_, _) => await SetBaseline();
        verify.Click += async (_, _) => await Verify(_files.SelectedTags<VaultFile>());
        verifyAll.Click += async (_, _) => await Verify(VaultService.GetAll());
        tool.Click += (_, _) => { using var d = new HashToolDialog(); d.ShowDialog(FindForm()); };
        copy.Click += (_, _) =>
        {
            if (_files.SelectedTag<VaultFile>() is { LastHash: { } h }) Clipboard.SetText(h);
        };
        _files.SelectionChanged += (_, _) => ShowHistory();
        _files.Columns[2].DefaultCellStyle.Font = _files.Columns[3].DefaultCellStyle.Font = Theme.Mono;
        _history.Columns[3].DefaultCellStyle.Font = _history.Columns[4].DefaultCellStyle.Font = Theme.Mono;

        var hint = Theme.Hint("A mismatch shows the content changed since the baseline. It does not show who changed it or whether the change was malicious — use Investigation to examine the evidence.");
        var split = Theme.Split(_files,
            Theme.VStack((Theme.SectionTitle("Check history for the selected file"), 0), (_history, 100)),
            0.58, Orientation.Horizontal);

        Body.Controls.Add(Theme.VStack(
            (hint, -1),
            (Theme.Row(baseline, verify, verifyAll, tool, copy, _summary), 0),
            (split, 100)));

        AppEvents.VaultChanged += RequestRefresh;
    }

    protected override void RefreshData()
    {
        var selected = _files.SelectedTag<VaultFile>()?.Id;
        var all = VaultService.GetAll();
        _files.Rows.Clear();
        foreach (var f in all)
        {
            var row = _files.AddRow(f, f.Name, f.Status, f.BaselineHash ?? "— none —", f.LastHash ?? "—", Time.Local(f.LastCheckUtc));
            row.Tint(1, Theme.StatusColor(f.Status), bold: true);
            if (f.Status == FileStatus.Modified) row.Tint(3, Theme.Red);
        }
        var s = VaultService.Stats();
        _summary.Text = $"{s.Intact} intact · {s.Modified} modified · {s.Missing} missing · {s.NoBaseline} without baseline";
        if (selected.HasValue) _files.Reselect<VaultFile>(f => f.Id == selected);
        ShowHistory();
    }

    private void ShowHistory()
    {
        _history.Rows.Clear();
        if (_files.SelectedTag<VaultFile>() is not { } f) return;
        foreach (var c in VaultService.GetChecks(f.Id))
        {
            var row = _history.AddRow(c, Time.Local(c.TimestampUtc), c.Trigger, c.Result, c.ExpectedHash ?? "—", c.ActualHash ?? "—");
            row.Tint(2, c.Result switch
            {
                "MATCH" or "BASELINE_CREATED" => Theme.Green,
                "MISMATCH" => Theme.Red,
                "MISSING" or "ERROR" or "BASELINE_UPDATED" => Theme.Amber,
                _ => Theme.Muted,
            }, bold: true);
        }
    }

    private async Task SetBaseline()
    {
        var sel = _files.SelectedTags<VaultFile>();
        if (sel.Count == 0) { Info("Select one or more files first."); return; }
        if (sel.Any(f => f.BaselineHash != null) &&
            !Confirm("Some selected files already have a baseline.\n\nReplacing a baseline means you ACCEPT the file's current content as trusted. " +
                     "This is recorded in the audit log. Continue?")) return;
        var errors = await RunBusy(() =>
        {
            var errs = new List<string>();
            foreach (var f in sel)
                try { VaultService.SetBaseline(f.Id); } catch (Exception ex) { errs.Add($"{f.Name}: {ex.Message}"); }
            return errs;
        });
        ForceRefresh();
        if (errors is { Count: > 0 }) Warn(string.Join("\n", errors));
    }

    private async Task Verify(List<VaultFile> files)
    {
        if (files.Count == 0) { Info("Nothing to verify. Select files, or add files on the File Security screen."); return; }
        var results = await RunBusy(() => files.Select(f => VaultService.Verify(f.Id, files.Count == 1 ? "Manual: Verify Selected" : "Manual: Verify All")).ToList());
        ForceRefresh();
        if (results == null) return;
        if (results.Count == 1)
        {
            var r = results[0];
            var msg = $"{r.File?.Name}\n\nResult: {r.Result}\n{r.Message}\n\nBaseline: {r.ExpectedHash ?? "none"}\nCurrent:  {r.ActualHash ?? "—"}";
            if (r.Result == FileStatus.Intact) Info(msg, "Integrity verified"); else Warn(msg, "Integrity check");
            return;
        }
        int bad = results.Count(r => r.Result is FileStatus.Modified or FileStatus.Missing or FileStatus.Error);
        var text = $"Verified {results.Count} file(s): {results.Count(r => r.Result == FileStatus.Intact)} intact, " +
                   $"{results.Count(r => r.Result == FileStatus.Modified)} modified, {results.Count(r => r.Result == FileStatus.Missing)} missing.";
        if (bad > 0) Warn(text + "\n\nModified/missing files are listed in the Audit Logs and on the Dashboard.", "Integrity check");
        else Info(text, "Integrity check");
    }
}
