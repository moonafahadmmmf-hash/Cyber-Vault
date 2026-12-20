using System.Diagnostics;
using CyberVault.Data;
using CyberVault.Models;
using CyberVault.Services;

namespace CyberVault.UI.Views;

/// <summary>Module 5 — forensic investigation workspace (cases, evidence, events, notes, preserved copies).</summary>
public sealed class InvestigationView : ViewBase
{
    private readonly DataGridView _cases = Theme.Grid(("Case", 32), ("Title", 48), ("Status", 20));
    private readonly Label _caseHeader = Theme.Label("Select or create an investigation", Theme.Text, Theme.Section);
    private readonly Panel _tabHost = new() { Dock = DockStyle.Fill, BackColor = Color.Transparent };
    private readonly FlowLayoutPanel _tabBar = Theme.Row();
    private readonly Dictionary<string, (Button Button, Control Page)> _tabs = new();
    private string _activeTab = "Overview";

    // Overview
    private readonly TextBox _title = Theme.Input(520);
    private readonly TextBox _desc = Theme.Input(520, multiline: true);
    private readonly TextBox _analyst = Theme.Input(260);
    private readonly Label _overviewInfo = Theme.Label("", Theme.Muted);

    // Tabs
    private readonly DataGridView _files = Theme.Grid(("File", 40), ("Baseline at link time", 26), ("Current status", 14), ("Linked", 16));
    private readonly DataGridView _events = Theme.Grid(("#", 6), ("Time", 15), ("Severity", 9), ("Event", 16), ("Path", 26), ("Details", 34));
    private readonly DataGridView _copies = Theme.Grid(("Time", 15), ("Source", 28), ("Read-only copy", 30), ("SHA-256", 20), ("Verified", 8));
    private readonly DataGridView _notes = Theme.Grid(("Time", 16), ("Author", 14), ("Note", 70));
    private readonly TextBox _noteText = Theme.Input(500, multiline: true);

    private readonly Button _closeReopen = Theme.Btn("Close Case");

    public InvestigationView() : base("Forensic Investigation", "Open a case, link evidence files and audit events, preserve verified copies and record findings.")
    {
        // ---- left: case list
        var newCase = Theme.Btn("+ New Investigation", Theme.Accent);
        newCase.Click += (_, _) => NewCase();
        _closeReopen.Click += (_, _) => ToggleStatus();
        _cases.MultiSelect = false;
        _cases.SelectionChanged += (_, _) => LoadCase();
        var left = Theme.VStack((Theme.Row(newCase, _closeReopen), 0), (_cases, 100));

        // ---- right: case workspace
        var timeline = Theme.Btn("View Timeline →");
        var report = Theme.Btn("Generate Report →", Theme.Accent);
        timeline.Click += (_, _) => { if (Current is { } c) MainForm.Instance?.OpenTimeline(c.Id); };
        report.Click += (_, _) => { if (Current is { } c) MainForm.Instance?.OpenReport(c.Id); };

        AddTab("Overview", BuildOverview());
        AddTab("Evidence Files", BuildFilesTab());
        AddTab("Linked Events", BuildEventsTab());
        AddTab("Preserved Copies", BuildCopiesTab());
        AddTab("Analyst Notes", BuildNotesTab());
        SelectTab("Overview");

        var right = Theme.VStack((_caseHeader, 0), (Theme.Row(timeline, report), 0), (_tabBar, 0), (_tabHost, 100));
        right.Padding = new Padding(10, 0, 0, 0);
        Body.Controls.Add(Theme.Split(left, right, 0.30, Orientation.Vertical));

        AppEvents.InvestigationsChanged += RequestRefresh;
        AppEvents.VaultChanged += RequestRefresh;
    }

    private Investigation? Current => _cases.SelectedTag<Investigation>();

    /// <summary>Called from other screens (Activity-to-Investigation).</summary>
    public void ShowCase(long id)
    {
        ForceRefresh();
        _cases.Reselect<Investigation>(i => i.Id == id);
        SelectTab("Linked Events");
    }

    // ------------------------------------------------------------------ tabs

    private void AddTab(string name, Control page)
    {
        var b = Theme.Btn(name);
        b.Click += (_, _) => SelectTab(name);
        _tabBar.Controls.Add(b);
        page.Dock = DockStyle.Fill;
        page.Visible = false;
        _tabHost.Controls.Add(page);
        _tabs[name] = (b, page);
    }

    private void SelectTab(string name)
    {
        _activeTab = name;
        foreach (var (key, (button, page)) in _tabs)
        {
            bool on = key == name;
            page.Visible = on;
            button.BackColor = on ? Theme.Selection : Theme.PanelAlt;
            button.FlatAppearance.BorderColor = on ? Theme.Accent : Theme.Border;
        }
    }

    private Control BuildOverview()
    {
        _desc.Height = 120;
        var save = Theme.Btn("Save Changes", Theme.Accent);
        save.Click += (_, _) =>
        {
            if (Current is not { } c) return;
            if (string.IsNullOrWhiteSpace(_title.Text)) { Warn("Title cannot be empty."); return; }
            InvestigationService.Update(c.Id, _title.Text, _desc.Text, _analyst.Text);
            Info("Saved.");
        };
        var flow = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, BackColor = Color.Transparent };
        flow.Controls.AddRange([
            Theme.Label("Title"), _title,
            Theme.Label("Description / scope"), _desc,
            Theme.Label("Lead analyst"), _analyst,
            save, _overviewInfo,
            Theme.Label("Workflow: 1) link evidence files  2) auto-link or send related events  3) preserve verified copies  4) write notes  5) generate the report.", Theme.Muted),
        ]);
        return flow;
    }

    private Control BuildFilesTab()
    {
        var link = Theme.Btn("+ Link Vault Files…", Theme.Accent);
        var unlink = Theme.Btn("Unlink");
        var verify = Theme.Btn("Verify Integrity", Theme.Green);
        var preserve = Theme.Btn("Preserve Evidence Copy", Theme.Purple);
        var auto = Theme.Btn("Auto-link Related Events");
        link.Click += (_, _) =>
        {
            if (Current is not { } c) return;
            using var d = new PickVaultFilesDialog();
            if (d.ShowDialog(FindForm()) != DialogResult.OK) return;
            int n = d.Selected.Count(f => InvestigationService.LinkFile(c.Id, f));
            if (n > 0 && Confirm($"{n} file(s) linked.\n\nAlso link all recorded activity events for these files?"))
                Info($"{InvestigationService.AutoLinkEvents(c.Id)} event(s) linked.");
            ForceRefresh();
        };
        unlink.Click += (_, _) =>
        {
            if (Current is not { } c) return;
            foreach (var f in _files.SelectedTags<InvestigationFile>()) InvestigationService.UnlinkFile(c.Id, f);
            ForceRefresh();
        };
        verify.Click += async (_, _) =>
        {
            var ids = _files.SelectedTags<InvestigationFile>().Where(f => f.FileId.HasValue).Select(f => f.FileId!.Value).ToList();
            if (ids.Count == 0) { Info("Select evidence files that are still in the vault."); return; }
            var results = await RunBusy(() => ids.Select(id => VaultService.Verify(id, "Investigation")).ToList());
            ForceRefresh();
            if (results != null)
                Info(string.Join("\n", results.Select(r => $"{r.File?.Name}: {r.Result}")), "Integrity results");
        };
        preserve.Click += async (_, _) =>
        {
            if (Current is not { } c) return;
            var sel = _files.SelectedTags<InvestigationFile>();
            if (sel.Count == 0) { Info("Select evidence files to preserve."); return; }
            var copies = await RunBusy(() => sel.Select(f =>
            {
                var path = f.FileId is { } id && VaultService.Get(id) is { } vf ? vf.Path : f.Path;
                return InvestigationService.PreserveCopy(c.Id, path);
            }).ToList());
            ForceRefresh();
            if (copies == null) return;
            Info(string.Join("\n\n", copies.Select(x => $"{Path.GetFileName(x.SourcePath)} → {(x.Verified ? "copy verified ✔" : "VERIFICATION FAILED ✖")}\nSHA-256 {x.CopyHash}")),
                "Evidence preserved");
            SelectTab("Preserved Copies");
        };
        auto.Click += (_, _) =>
        {
            if (Current is not { } c) return;
            Info($"{InvestigationService.AutoLinkEvents(c.Id)} new event(s) linked for this case's evidence files.");
            ForceRefresh();
        };
        return Theme.VStack((Theme.Row(link, unlink, verify, preserve, auto), 0), (_files, 100));
    }

    private Control BuildEventsTab()
    {
        var unlink = Theme.Btn("Unlink Event");
        var auto = Theme.Btn("Auto-link Events for Evidence Files");
        var logs = Theme.Btn("Find More in Audit Logs →");
        unlink.Click += (_, _) =>
        {
            if (Current is not { } c) return;
            foreach (var e in _events.SelectedTags<AuditEntry>()) InvestigationService.UnlinkEvent(c.Id, e.Id);
            ForceRefresh();
        };
        auto.Click += (_, _) =>
        {
            if (Current is not { } c) return;
            Info($"{InvestigationService.AutoLinkEvents(c.Id)} new event(s) linked.");
            ForceRefresh();
        };
        logs.Click += (_, _) => MainForm.Instance?.Navigate("Audit Logs");
        return Theme.VStack(
            (Theme.Row(unlink, auto, logs), 0),
            (Theme.Label("Events arrive here from the Dashboard, Activity Monitor or Audit Logs using “Send to Investigation”.", Theme.Muted), 0),
            (_events, 100));
    }

    private Control BuildCopiesTab()
    {
        var open = Theme.Btn("Open Evidence Folder");
        var recheck = Theme.Btn("Re-verify Copies", Theme.Green);
        open.Click += (_, _) =>
        {
            if (Current is not { } c) return;
            var dir = Path.Combine(Database.EvidenceDirectory, c.CaseNo);
            Directory.CreateDirectory(dir);
            Process.Start("explorer.exe", $"\"{dir}\"");
        };
        recheck.Click += async (_, _) =>
        {
            var copies = _copies.Rows.Cast<DataGridViewRow>().Select(r => r.Tag).OfType<EvidenceCopy>().ToList();
            if (copies.Count == 0) return;
            var lines = await RunBusy(() => copies.Select(x =>
            {
                if (!File.Exists(x.CopyPath)) return $"✖ {Path.GetFileName(x.CopyPath)}: copy is missing";
                var h = HashService.ComputeFileHash(x.CopyPath);
                return h == x.CopyHash ? $"✔ {Path.GetFileName(x.CopyPath)}: unchanged" : $"✖ {Path.GetFileName(x.CopyPath)}: COPY HAS CHANGED";
            }).ToList());
            if (lines != null) Info(string.Join("\n", lines), "Evidence copies");
        };
        return Theme.VStack(
            (Theme.Row(open, recheck), 0),
            (Theme.Label("Copies are stored read-only in the case folder; each copy's SHA-256 was compared with the original at copy time.", Theme.Muted), 0),
            (_copies, 100));
    }

    private Control BuildNotesTab()
    {
        _noteText.Height = 70;
        _noteText.Dock = DockStyle.Fill;
        var add = Theme.Btn("Add Note", Theme.Accent);
        add.Click += (_, _) =>
        {
            if (Current is not { } c || string.IsNullOrWhiteSpace(_noteText.Text)) return;
            InvestigationService.AddNote(c.Id, _noteText.Text, string.IsNullOrWhiteSpace(_analyst.Text) ? Environment.UserName : _analyst.Text);
            _noteText.Text = "";
            ForceRefresh();
        };
        _notes.Columns[2].DefaultCellStyle.WrapMode = DataGridViewTriState.True;
        _notes.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;
        return Theme.VStack(
            (_notes, 100),
            (Theme.Label("New note (findings, observations, next steps). Notes are time-stamped and cannot be edited later.", Theme.Muted), 0),
            (_noteText, -1),
            (Theme.Row(add), 0));
    }

    // ------------------------------------------------------------------ data

    protected override void RefreshData()
    {
        var selected = Current?.Id;
        var all = InvestigationService.GetAll();
        _cases.Rows.Clear();
        foreach (var i in all)
        {
            var row = _cases.AddRow(i, i.CaseNo, i.Title, i.Status);
            row.Tint(2, i.Status == "Open" ? Theme.Green : Theme.Muted, bold: true);
        }
        if (selected.HasValue) _cases.Reselect<Investigation>(i => i.Id == selected);
        LoadCase();
    }

    private void LoadCase()
    {
        _files.Rows.Clear(); _events.Rows.Clear(); _copies.Rows.Clear(); _notes.Rows.Clear();
        var c = Current;
        _tabHost.Enabled = _tabBar.Enabled = _closeReopen.Enabled = c != null;
        if (c == null)
        {
            _caseHeader.Text = "Select or create an investigation";
            _title.Text = _desc.Text = _analyst.Text = _overviewInfo.Text = "";
            return;
        }
        c = InvestigationService.Get(c.Id)!;
        _caseHeader.Text = $"{c.CaseNo}  ·  {c.Title}  ·  {c.Status}";
        _caseHeader.ForeColor = c.Status == "Open" ? Theme.Text : Theme.Muted;
        _closeReopen.Text = c.Status == "Open" ? "Close Case" : "Reopen Case";
        if (!_title.Focused) _title.Text = c.Title;
        if (!_desc.Focused) _desc.Text = c.Description ?? "";
        if (!_analyst.Focused) _analyst.Text = c.Analyst ?? "";

        var files = InvestigationService.GetFiles(c.Id);
        foreach (var f in files)
        {
            var vf = f.FileId.HasValue ? VaultService.Get(f.FileId.Value) : null;
            var status = vf?.Status ?? "Removed from vault";
            var row = _files.AddRow(f, vf?.Path ?? f.Path, f.BaselineHash ?? "none", status, Time.Local(f.LinkedUtc));
            row.Tint(2, Theme.StatusColor(status), bold: true);
            row.Cells[1].Style.Font = Theme.Mono;
        }
        var events = InvestigationService.GetEvents(c.Id);
        foreach (var e in events)
        {
            var row = _events.AddRow(e, e.Id, Time.Local(e.TimestampUtc), e.Severity, e.EventType,
                e.OldPath != null ? $"{e.OldPath} → {e.Path}" : e.Path, e.Details);
            row.Tint(2, Theme.SeverityColor(e.Severity), bold: true);
        }
        var copies = InvestigationService.GetCopies(c.Id);
        foreach (var x in copies)
        {
            var row = _copies.AddRow(x, Time.Local(x.TimestampUtc), x.SourcePath, x.CopyPath, x.CopyHash, x.Verified ? "✔ Yes" : "✖ NO");
            row.Tint(4, x.Verified ? Theme.Green : Theme.Red, bold: true);
            row.Cells[3].Style.Font = Theme.Mono;
        }
        var notes = InvestigationService.GetNotes(c.Id);
        foreach (var n in notes) _notes.AddRow(n, Time.Local(n.TimestampUtc), n.Author, n.Note);

        _overviewInfo.Text = $"Opened {Time.Local(c.CreatedUtc)}" + (c.ClosedUtc.HasValue ? $" · closed {Time.Local(c.ClosedUtc)}" : "") +
                             $"  ·  {files.Count} evidence file(s) · {events.Count} event(s) · {copies.Count} preserved cop(ies) · {notes.Count} note(s)";
        _tabs["Evidence Files"].Button.Text = $"Evidence Files ({files.Count})";
        _tabs["Linked Events"].Button.Text = $"Linked Events ({events.Count})";
        _tabs["Preserved Copies"].Button.Text = $"Preserved Copies ({copies.Count})";
        _tabs["Analyst Notes"].Button.Text = $"Analyst Notes ({notes.Count})";
    }

    private void NewCase()
    {
        using var d = new NewInvestigationDialog();
        if (d.ShowDialog(FindForm()) != DialogResult.OK) return;
        var inv = InvestigationService.Create(d.CaseTitle, d.Description, d.Analyst);
        ForceRefresh();
        _cases.Reselect<Investigation>(i => i.Id == inv.Id);
        SelectTab("Evidence Files");
    }

    private void ToggleStatus()
    {
        if (Current is not { } c) return;
        var next = c.Status == "Open" ? "Closed" : "Open";
        if (!Confirm($"{(next == "Closed" ? "Close" : "Reopen")} investigation {c.CaseNo}?")) return;
        InvestigationService.SetStatus(c.Id, next);
        ForceRefresh();
    }
}
