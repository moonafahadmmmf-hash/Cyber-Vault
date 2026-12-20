using CyberVault.Data;
using CyberVault.Models;
using CyberVault.Services;

namespace CyberVault.UI.Views;

/// <summary>Module 4 — tamper-evident security audit log with filtering and export.</summary>
public sealed class AuditLogView : ViewBase
{
    private readonly DataGridView _grid = Theme.Grid(("#", 6), ("Time", 14), ("Severity", 8), ("Event", 15), ("Path", 28), ("Details", 40), ("Source", 9));
    private readonly TextBox _detail = Theme.Input(100, multiline: true);
    private readonly DateTimePicker _from = Theme.DatePicker();
    private readonly DateTimePicker _to = Theme.DatePicker();
    private readonly ComboBox _type = Theme.Combo(190);
    private readonly ComboBox _severity = Theme.Combo(100);
    private readonly ComboBox _source = Theme.Combo(110);
    private readonly TextBox _path = Theme.Input(170);
    private readonly Label _count = Theme.Label("", Theme.Muted);
    private const string Any = "(any)";

    public AuditLogView() : base("Audit Logs", "Every detected activity and analyst action, time-stamped and hash-chained so tampering with the log can be detected.")
    {
        _detail.ReadOnly = true;
        _detail.Font = Theme.Mono;
        _detail.Dock = DockStyle.Fill;
        _grid.Columns[0].DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleRight;
        _severity.Items.AddRange([Any, .. Severity.All]);
        _source.Items.AddRange([Any, .. Sources.All]);
        _severity.SelectedIndex = _source.SelectedIndex = 0;
        _from.Value = DateTime.Now.Date.AddDays(-7);

        var apply = Theme.Btn("Apply Filter", Theme.Accent);
        var reset = Theme.Btn("Reset");
        var verify = Theme.Btn("Verify Log Integrity", Theme.Green);
        var send = Theme.Btn("Send to Investigation →", Theme.Amber);
        var export = Theme.Btn("Export CSV…");

        apply.Click += (_, _) => ForceRefresh();
        _path.KeyDown += (_, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; ForceRefresh(); } };
        reset.Click += (_, _) =>
        {
            _from.Checked = _to.Checked = false;
            _type.SelectedIndex = _severity.SelectedIndex = _source.SelectedIndex = 0;
            _path.Text = "";
            ForceRefresh();
        };
        verify.Click += async (_, _) =>
        {
            var r = await RunBusy(AuditService.VerifyChain);
            if (r == null) return;
            AuditService.Log(EventTypes.LogVerified, r.Valid ? Severity.Info : Severity.Critical, null, r.Message);
            if (r.Valid) Info("✔ " + r.Message, "Audit log integrity");
            else
            {
                Warn("✖ " + r.Message, "Audit log integrity");
                if (r.BrokenAtId is { } id) _grid.Reselect<AuditEntry>(e => e.Id == id);
            }
        };
        send.Click += (_, _) => DashboardView.SendSelectedToInvestigation(_grid);
        export.Click += (_, _) =>
        {
            using var sfd = new SaveFileDialog { Filter = "CSV file (*.csv)|*.csv", FileName = $"CyberVault_AuditLog_{DateTime.Now:yyyyMMdd_HHmm}.csv" };
            if (sfd.ShowDialog(FindForm()) != DialogResult.OK) return;
            try
            {
                AuditService.ExportCsv(_grid.Rows.Cast<DataGridViewRow>().Select(r => r.Tag).OfType<AuditEntry>(), sfd.FileName);
                Info($"Exported {_grid.Rows.Count} entries to:\n{sfd.FileName}");
            }
            catch (Exception ex) { ShowError(ex); }
        };
        _grid.SelectionChanged += (_, _) => ShowDetail();

        var filters = Theme.Row(
            Theme.Label("From"), _from, Theme.Label("To"), _to, Theme.Label("Event"), _type,
            Theme.Label("Severity"), _severity, Theme.Label("Source"), _source, Theme.Label("Path contains"), _path, apply, reset);
        var split = Theme.Split(_grid,
            Theme.VStack((Theme.SectionTitle("Selected entry (including its hash-chain values)"), 0), (_detail, 100)),
            0.72, Orientation.Horizontal);

        Body.Controls.Add(Theme.VStack(
            (filters, 0),
            (Theme.Row(verify, send, export, _count), 0),
            (split, 100)));

        AppEvents.AuditLogged += _ => RequestRefresh();
    }

    protected override void RefreshData()
    {
        // Keep the event-type list current.
        var current = _type.SelectedItem as string;
        _type.Items.Clear();
        _type.Items.Add(Any);
        foreach (var t in AuditService.DistinctEventTypes()) _type.Items.Add(t);
        _type.SelectedItem = current != null && _type.Items.Contains(current) ? current : Any;

        var f = new AuditFilter
        {
            FromUtc = _from.Checked ? _from.Value.ToUniversalTime() : null,
            ToUtc = _to.Checked ? _to.Value.ToUniversalTime() : null,
            EventType = _type.SelectedItem as string is { } et && et != Any ? et : null,
            Severity = _severity.SelectedItem as string is { } sv && sv != Any ? sv : null,
            Source = _source.SelectedItem as string is { } so && so != Any ? so : null,
            PathContains = string.IsNullOrWhiteSpace(_path.Text) ? null : _path.Text.Trim(),
            Limit = 5000,
        };
        var selected = _grid.SelectedTag<AuditEntry>()?.Id;
        var entries = AuditService.Query(f);
        _grid.Rows.Clear();
        foreach (var e in entries)
        {
            var row = _grid.AddRow(e, e.Id, Time.Local(e.TimestampUtc), e.Severity, e.EventType,
                e.OldPath != null ? $"{e.OldPath} → {e.Path}" : e.Path, e.Details, e.Source);
            row.Tint(2, Theme.SeverityColor(e.Severity), bold: true);
            row.Tint(3, Theme.SeverityColor(e.Severity));
        }
        _count.Text = $"{entries.Count} entr{(entries.Count == 1 ? "y" : "ies")} shown" + (entries.Count >= f.Limit ? $" (newest {f.Limit})" : "");
        if (selected.HasValue) _grid.Reselect<AuditEntry>(e => e.Id == selected);
        ShowDetail();
    }

    private void ShowDetail()
    {
        if (_grid.SelectedTag<AuditEntry>() is not { } e) { _detail.Text = ""; return; }
        _detail.Text =
            $"Entry #{e.Id}   {e.Severity.ToUpper()}   {e.EventType}   (source: {e.Source})\r\n" +
            $"Time:        {Time.Local(e.TimestampUtc)} local   |   {e.TimestampText} UTC\r\n" +
            (e.OldPath != null ? $"Old path:    {e.OldPath}\r\n" : "") +
            $"Path:        {e.Path ?? "—"}\r\n" +
            $"Details:     {e.Details}\r\n" +
            $"Prev hash:   {e.PrevHash}\r\n" +
            $"Entry hash:  {e.EntryHash}";
    }
}
