using CyberVault.Data;
using CyberVault.Models;
using CyberVault.Services;

namespace CyberVault.UI.Views;

/// <summary>Module 3 — real-time file activity monitoring with a live event feed.</summary>
public sealed class MonitoringView : ViewBase
{
    private readonly DataGridView _targets = Theme.Grid(("State", 10), ("Path", 55), ("Type", 10), ("Subfolders", 10), ("Added", 15));
    private readonly DataGridView _feed = Theme.Grid(("Time", 14), ("Severity", 8), ("Event", 15), ("Path", 33), ("Details", 40));
    private readonly CheckBox _subdirs = Theme.Check("Include subfolders", true);
    private readonly Label _stats = Theme.Label("", Theme.Muted);
    private const int FeedLimit = 500;

    private static readonly HashSet<string> MonitorTypes =
    [
        EventTypes.Created, EventTypes.Modified, EventTypes.Renamed, EventTypes.Deleted,
        EventTypes.MonitorStarted, EventTypes.MonitorStopped, EventTypes.MonitorError,
        EventTypes.IntegrityMismatch, EventTypes.IntegrityOk, EventTypes.FileMissing,
    ];

    public MonitoringView() : base("Activity Monitor", "Real-time detection of file create / modify / rename / delete events using Windows file-system notifications.")
    {
        var addFolder = Theme.Btn("+ Watch Folder…", Theme.Accent);
        var addFile = Theme.Btn("+ Watch File…", Theme.Accent);
        var start = Theme.Btn("▶ Start", Theme.Green);
        var stop = Theme.Btn("■ Stop", Theme.Red);
        var startAll = Theme.Btn("Start All");
        var stopAll = Theme.Btn("Stop All");
        var remove = Theme.Btn("Remove");
        var clear = Theme.Btn("Clear Feed");
        var send = Theme.Btn("Send Event to Investigation →", Theme.Amber);

        addFolder.Click += (_, _) =>
        {
            using var fbd = new FolderBrowserDialog { Description = "Choose a folder to watch", UseDescriptionForTitle = true };
            if (fbd.ShowDialog(FindForm()) == DialogResult.OK) AddAndStart(fbd.SelectedPath, false);
        };
        addFile.Click += (_, _) =>
        {
            using var ofd = new OpenFileDialog { Title = "Choose a file to watch" };
            if (ofd.ShowDialog(FindForm()) == DialogResult.OK) AddAndStart(ofd.FileName, true);
        };
        start.Click += (_, _) => ForSelected(t => MonitorService.Start(t.Id));
        stop.Click += (_, _) => ForSelected(t => MonitorService.Stop(t.Id));
        startAll.Click += (_, _) => { foreach (var t in MonitorService.GetTargets()) Try(() => MonitorService.Start(t.Id)); };
        stopAll.Click += (_, _) => { foreach (var t in MonitorService.GetTargets()) MonitorService.Stop(t.Id); };
        remove.Click += (_, _) =>
        {
            if (_targets.SelectedTags<MonitorTarget>().Count > 0 && Confirm("Stop and remove the selected watch target(s)?"))
                ForSelected(t => MonitorService.RemoveTarget(t.Id));
        };
        clear.Click += (_, _) => _feed.Rows.Clear();
        send.Click += (_, _) => DashboardView.SendSelectedToInvestigation(_feed);
        _feed.CellDoubleClick += (_, _) => DashboardView.SendSelectedToInvestigation(_feed);

        var hint = Theme.Hint("Tip: open a watched folder in Explorer, then create, edit, rename or delete a file — events appear here instantly. " +
                              "Changes to protected files are hash-verified automatically. Events are NOT recorded while monitoring is stopped or the app is closed.");
        var top = Theme.VStack((Theme.Row(addFolder, addFile, _subdirs, start, stop, startAll, stopAll, remove), 0), (_targets, 100));
        var bottom = Theme.VStack((Theme.SectionTitle("Live event feed"), 0), (Theme.Row(send, clear, _stats), 0), (_feed, 100));
        Body.Controls.Add(Theme.VStack((hint, -1), (Theme.Split(top, bottom, 0.36, Orientation.Horizontal), 100)));

        AppEvents.MonitorsChanged += RequestRefresh;
        AppEvents.AuditLogged += e =>
        {
            if (e.Source is Sources.Monitor or Sources.AutoVerify || e.EventType is EventTypes.MonitorStarted or EventTypes.MonitorStopped)
                Post(() => AddFeedRow(e, atTop: true));
        };
        HandleCreated += (_, _) => LoadRecentFeed();
    }

    protected override void RefreshData()
    {
        var selected = _targets.SelectedTag<MonitorTarget>()?.Id;
        var targets = MonitorService.GetTargets();
        _targets.Rows.Clear();
        foreach (var t in targets)
        {
            bool active = MonitorService.IsActive(t.Id);
            var row = _targets.AddRow(t, active ? "● Active" : "○ Stopped", t.Path, t.IsFile ? "File" : "Folder",
                t.IsFile ? "—" : t.IncludeSubdirs ? "Yes" : "No", Time.Local(t.AddedUtc));
            row.Tint(0, active ? Theme.Green : Theme.Muted, bold: true);
        }
        if (selected.HasValue) _targets.Reselect<MonitorTarget>(t => t.Id == selected);
        UpdateStats();
    }

    private void LoadRecentFeed()
    {
        _feed.Rows.Clear();
        var recent = AuditService.Query(new AuditFilter { Limit = 1000, Ascending = true })
            .Where(e => e.Source is Sources.Monitor or Sources.AutoVerify || MonitorTypes.Contains(e.EventType) && e.Source != Sources.App)
            .TakeLast(150);
        foreach (var e in recent) AddFeedRow(e, atTop: true);
    }

    private void AddFeedRow(AuditEntry e, bool atTop)
    {
        int idx = atTop ? 0 : _feed.Rows.Count;
        _feed.Rows.Insert(idx, Time.Local(e.TimestampUtc), e.Severity, e.EventType,
            e.OldPath != null ? $"{e.OldPath} → {e.Path}" : e.Path ?? "", e.Details ?? "");
        var row = _feed.Rows[idx];
        row.Tag = e;
        row.Tint(1, Theme.SeverityColor(e.Severity), bold: true);
        row.Tint(2, e.EventType switch
        {
            EventTypes.Created => Theme.Green,
            EventTypes.Modified => Theme.Accent,
            EventTypes.Renamed => Theme.Purple,
            EventTypes.Deleted or EventTypes.IntegrityMismatch or EventTypes.FileMissing => Theme.Red,
            _ => Theme.Muted,
        }, bold: true);
        while (_feed.Rows.Count > FeedLimit) _feed.Rows.RemoveAt(_feed.Rows.Count - 1);
        UpdateStats();
    }

    private void UpdateStats() =>
        _stats.Text = $"{MonitorService.ActiveCount} active watcher(s) · {MonitorService.EventsReceived} OS notification(s) received this session";

    private void AddAndStart(string path, bool isFile)
    {
        Try(() =>
        {
            var t = MonitorService.AddTarget(path, isFile, _subdirs.Checked);
            MonitorService.Start(t.Id);
        });
    }

    private void ForSelected(Action<MonitorTarget> a)
    {
        var sel = _targets.SelectedTags<MonitorTarget>();
        if (sel.Count == 0) { Info("Select a watch target first."); return; }
        foreach (var t in sel) Try(() => a(t));
    }

    private void Try(Action a)
    {
        try { a(); } catch (Exception ex) { ShowError(ex); }
    }
}
