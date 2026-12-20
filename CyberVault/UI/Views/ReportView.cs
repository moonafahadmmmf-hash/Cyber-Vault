using System.Diagnostics;
using CyberVault.Data;
using CyberVault.Models;
using CyberVault.Services;

namespace CyberVault.UI.Views;

/// <summary>Module 7 — evidence report generation and report-tamper verification.</summary>
public sealed class ReportView : ViewBase
{
    private readonly ComboBox _scope = Theme.Combo(420);
    private readonly TextBox _analyst = Theme.Input(260);
    private readonly TextBox _folder = Theme.Input(420);
    private readonly CheckBox _recompute = Theme.Check("Re-compute SHA-256 of every evidence file now", true);
    private readonly CheckBox _timeline = Theme.Check("Include forensic timeline", true);
    private readonly CheckBox _metadata = Theme.Check("Include file-system timestamps in timeline", true);
    private readonly CheckBox _notes = Theme.Check("Include analyst notes", true);
    private readonly TextBox _result = Theme.Input(100, multiline: true);
    private readonly DataGridView _history = Theme.Grid(("Time", 18), ("Report file", 45), ("Details", 37));
    private ReportResult? _last;
    private const string EntireVault = "Entire vault — all protected files and recent alerts";

    public ReportView() : base("Evidence Reports", "Organise findings, hashes, events and the timeline into a structured, hash-sealed report.")
    {
        _analyst.Text = Environment.UserName;
        _folder.Text = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "Cyber Vault Reports");
        _result.ReadOnly = true;
        _result.Font = Theme.Mono;
        _result.Height = 92;

        var browse = Theme.Btn("Browse…");
        var generate = Theme.Btn("Generate Report", Theme.Accent);
        var openReport = Theme.Btn("Open Report");
        var openFolder = Theme.Btn("Open Folder");
        var verify = Theme.Btn("Verify a Report File…", Theme.Green);

        browse.Click += (_, _) =>
        {
            using var fbd = new FolderBrowserDialog { SelectedPath = _folder.Text, Description = "Report output folder", UseDescriptionForTitle = true };
            if (fbd.ShowDialog(FindForm()) == DialogResult.OK) _folder.Text = fbd.SelectedPath;
        };
        generate.Click += async (_, _) => await Generate();
        openReport.Click += (_, _) => { if (_last != null) Open(_last.Path); };
        openFolder.Click += (_, _) =>
        {
            Directory.CreateDirectory(_folder.Text);
            Process.Start("explorer.exe", _last != null ? $"/select,\"{_last.Path}\"" : $"\"{_folder.Text}\"");
        };
        verify.Click += (_, _) =>
        {
            using var ofd = new OpenFileDialog { Filter = "Cyber Vault report (*.html)|*.html", InitialDirectory = _folder.Text, Title = "Choose a report to verify" };
            if (ofd.ShowDialog(FindForm()) != DialogResult.OK) return;
            var (ok, msg) = ReportService.VerifyReport(ofd.FileName);
            if (ok) Info("✔ " + msg, "Report verification"); else Warn("✖ " + msg, "Report verification");
        };
        _history.CellDoubleClick += (_, _) => { if (_history.SelectedTag<AuditEntry>() is { Path: { } p }) Open(p); };

        var form = new TableLayoutPanel { AutoSize = true, ColumnCount = 2, BackColor = Color.Transparent, Margin = new Padding(0) };
        form.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        form.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        void AddRow(string label, Control c) { form.Controls.Add(Theme.Label(label, Theme.Muted)); form.Controls.Add(c); }
        AddRow("Report scope", _scope);
        AddRow("Analyst name", _analyst);
        AddRow("Output folder", Theme.Row(_folder, browse));

        Body.Controls.Add(Theme.VStack(
            (form, 0),
            (Theme.Row(_recompute, _timeline, _metadata, _notes), 0),
            (Theme.Row(generate, openReport, openFolder, verify), 0),
            (_result, -1),
            (Theme.SectionTitle("Previously generated reports  (double-click to open)"), 0),
            (_history, 100)));

        AppEvents.InvestigationsChanged += RequestRefresh;
        AppEvents.AuditLogged += e => { if (e.EventType == EventTypes.ReportGenerated) RequestRefresh(); };
    }

    /// <summary>Pre-select an investigation (called from the Investigation screen).</summary>
    public void SelectInvestigation(long id)
    {
        ForceRefresh();
        foreach (var item in _scope.Items)
            if (item is Investigation i && i.Id == id) _scope.SelectedItem = item;
    }

    protected override void RefreshData()
    {
        var current = _scope.SelectedItem as Investigation;
        _scope.Items.Clear();
        _scope.Items.Add(EntireVault);
        foreach (var i in InvestigationService.GetAll()) _scope.Items.Add(i);
        _scope.SelectedItem = current != null
            ? _scope.Items.Cast<object>().FirstOrDefault(o => o is Investigation i && i.Id == current.Id) ?? EntireVault
            : _scope.Items.Count > 1 ? _scope.Items[1] : EntireVault;

        _history.Rows.Clear();
        foreach (var e in AuditService.Query(new AuditFilter { EventType = EventTypes.ReportGenerated, Limit = 200 }))
            _history.AddRow(e, Time.Local(e.TimestampUtc), e.Path, e.Details);
    }

    private async Task Generate()
    {
        var inv = _scope.SelectedItem as Investigation;
        var opts = new ReportOptions
        {
            InvestigationId = inv?.Id,
            Analyst = _analyst.Text.Trim(),
            RecomputeHashes = _recompute.Checked,
            IncludeTimeline = _timeline.Checked,
            IncludeMetadataInTimeline = _metadata.Checked,
            IncludeNotes = _notes.Checked,
        };
        var name = inv != null ? $"{inv.CaseNo}_EvidenceReport_{DateTime.Now:yyyyMMdd_HHmmss}.html"
                               : $"CyberVault_VaultReport_{DateTime.Now:yyyyMMdd_HHmmss}.html";
        var path = Path.Combine(_folder.Text.Trim(), name);

        var r = await RunBusy(() => ReportService.Generate(opts, path));
        if (r == null) return;
        _last = r;
        _result.Text = $"Report saved:   {r.Path}\r\nReport SHA-256: {r.Sha256}\r\nHash file:      {r.SidecarPath}\r\n" +
                       "Open the report in a browser and use Print → Save as PDF for a PDF copy.";
        ForceRefresh();
        if (Confirm("Report generated. Open it now?")) Open(r.Path);
    }

    private void Open(string path)
    {
        if (!File.Exists(path)) { Warn($"File not found:\n{path}"); return; }
        Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
    }
}
