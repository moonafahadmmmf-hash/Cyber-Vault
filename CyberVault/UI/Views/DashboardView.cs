using CyberVault.Data;
using CyberVault.Models;
using CyberVault.Services;

namespace CyberVault.UI.Views;

public sealed class DashboardView : ViewBase
{
    private readonly Dictionary<string, Label> _values = new();
    private readonly DataGridView _alerts = Theme.Grid(("Time", 16), ("Severity", 9), ("Event", 16), ("Path", 30), ("Details", 40));
    private readonly Label _chain = Theme.Label("", Theme.Muted);

    public DashboardView() : base("Security Dashboard", "Overview of protected files, integrity status, monitoring and investigations")
    {
        var workflow = new Label
        {
            Text = "DETECT   →   VERIFY   →   MONITOR   →   INVESTIGATE   →   REPORT",
            Font = new Font("Segoe UI Semibold", 12.5f), ForeColor = Theme.Accent, AutoSize = true,
            Margin = new Padding(0, 0, 0, 12),
        };

        var cards = new FlowLayoutPanel { AutoSize = true, WrapContents = true, BackColor = Color.Transparent, Margin = new Padding(0) };
        cards.Controls.AddRange([
            Card("files", "Files in vault", Theme.Accent),
            Card("intact", "Intact", Theme.Green),
            Card("modified", "Modified", Theme.Red),
            Card("missing", "Missing", Theme.Amber),
            Card("nobase", "No baseline", Theme.Muted),
            Card("monitors", "Active monitors", Theme.Accent),
            Card("events", "Events (24 h)", Theme.Purple),
            Card("critical", "Critical alerts (24 h)", Theme.Red),
            Card("cases", "Open investigations", Theme.Accent),
        ]);

        var verifyAll = Theme.Btn("Verify All Files", Theme.Accent);
        var verifyLog = Theme.Btn("Verify Audit Log Integrity");
        var send = Theme.Btn("Send Alert to Investigation →", Theme.Amber);
        verifyAll.Click += async (_, _) => await VerifyAll();
        verifyLog.Click += async (_, _) =>
        {
            var r = await RunBusy(AuditService.VerifyChain);
            if (r == null) return;
            AuditService.Log(EventTypes.LogVerified, r.Valid ? Severity.Info : Severity.Critical, null, r.Message);
            if (r.Valid) Info(r.Message, "Audit log integrity"); else Warn(r.Message, "Audit log integrity");
        };
        send.Click += (_, _) => SendSelectedToInvestigation(_alerts);
        _alerts.CellDoubleClick += (_, _) => SendSelectedToInvestigation(_alerts);

        Body.Controls.Add(Theme.VStack(
            (workflow, 0),
            (cards, 0),
            (Theme.SectionTitle("Recent security alerts  (warnings and critical events — double-click to investigate)"), 0),
            (Theme.Row(verifyAll, verifyLog, send, _chain), 0),
            (_alerts, 100)));

        AppEvents.AuditLogged += _ => RequestRefresh();
        AppEvents.VaultChanged += RequestRefresh;
        AppEvents.MonitorsChanged += RequestRefresh;
        AppEvents.InvestigationsChanged += RequestRefresh;
    }

    private Control Card(string key, string title, Color color)
    {
        var p = new Panel { Size = new Size(168, 86), BackColor = Theme.Panel, Margin = new Padding(0, 0, 12, 12) };
        var value = new Label { Text = "0", Font = Theme.Big, ForeColor = color, AutoSize = true, Location = new Point(14, 8) };
        var label = new Label { Text = title, ForeColor = Theme.Muted, AutoSize = true, Location = new Point(16, 56) };
        p.Paint += (_, e) =>
        {
            using var b = new SolidBrush(color);
            e.Graphics.FillRectangle(b, 0, 0, 4, p.Height);
        };
        p.Controls.Add(value);
        p.Controls.Add(label);
        _values[key] = value;
        return p;
    }

    protected override void RefreshData()
    {
        var s = VaultService.Stats();
        var since = DateTime.UtcNow.AddHours(-24);
        _values["files"].Text = s.Total.ToString();
        _values["intact"].Text = s.Intact.ToString();
        _values["modified"].Text = s.Modified.ToString();
        _values["missing"].Text = (s.Missing + s.Errors).ToString();
        _values["nobase"].Text = s.NoBaseline.ToString();
        _values["monitors"].Text = MonitorService.ActiveCount.ToString();
        _values["events"].Text = AuditService.CountSince(since).ToString();
        _values["critical"].Text = AuditService.CountSince(since, Severity.Critical).ToString();
        _values["cases"].Text = InvestigationService.OpenCount().ToString();

        var alerts = AuditService.Query(new AuditFilter { Limit = 200 })
            .Where(e => e.Severity != Severity.Info).Take(60).ToList();
        _alerts.Rows.Clear();
        foreach (var e in alerts)
        {
            var row = _alerts.AddRow(e, Time.Local(e.TimestampUtc), e.Severity, e.EventType, e.Path, e.Details);
            row.Tint(1, Theme.SeverityColor(e.Severity), bold: true);
            row.Tint(2, Theme.SeverityColor(e.Severity));
        }
        _chain.Text = alerts.Count == 0 ? "No alerts recorded yet." : $"{alerts.Count} recent alert(s)";
    }

    private async Task VerifyAll()
    {
        var files = VaultService.GetAll();
        if (files.Count == 0) { Info("The vault is empty. Add files on the File Security screen."); return; }
        var results = await RunBusy(() => files.Select(f => VaultService.Verify(f.Id, "Manual: Verify All")).ToList());
        if (results == null) return;
        Info($"Verified {results.Count} file(s).\n\n" +
             $"Intact: {results.Count(r => r.Result == FileStatus.Intact)}\n" +
             $"Modified: {results.Count(r => r.Result == FileStatus.Modified)}\n" +
             $"Missing: {results.Count(r => r.Result == FileStatus.Missing)}\n" +
             $"No baseline: {results.Count(r => r.Result == FileStatus.NoBaseline)}\n" +
             $"Errors: {results.Count(r => r.Result == FileStatus.Error)}", "Integrity verification");
    }

    /// <summary>The signature Activity-to-Investigation workflow, shared by several screens.</summary>
    internal static void SendSelectedToInvestigation(DataGridView grid)
    {
        var owner = grid.FindForm();
        var entries = grid.SelectedTags<AuditEntry>();
        if (entries.Count == 0)
        {
            MessageBox.Show(owner, "Select one or more events first.", "Send to Investigation");
            return;
        }
        var first = entries[0];
        var suggested = $"{first.EventType.Replace('_', ' ')} — {Path.GetFileName(first.Path ?? "") }".Trim(' ', '—');
        using var dlg = new PickInvestigationDialog(suggested);
        if (dlg.ShowDialog(owner) != DialogResult.OK || dlg.InvestigationId is not { } invId) return;
        var messages = entries.Select(e => InvestigationService.SendToInvestigation(invId, e)).ToList();
        var inv = InvestigationService.Get(invId)!;
        if (MessageBox.Show(owner, string.Join("\n", messages.Take(10)) + $"\n\nOpen {inv.CaseNo} now?", "Send to Investigation",
                MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
            MainForm.Instance?.OpenInvestigation(invId);
    }
}
