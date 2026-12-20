using CyberVault.Data;
using CyberVault.Services;
using CyberVault.UI.Views;

namespace CyberVault.UI;

/// <summary>Main window: sidebar navigation between the modules, plus a live status bar.</summary>
public sealed class MainForm : Form
{
    public static MainForm? Instance { get; private set; }

    private readonly Panel _content = new() { Dock = DockStyle.Fill, BackColor = Theme.Bg };
    private readonly Dictionary<string, ViewBase> _views = new();
    private readonly Dictionary<string, Button> _nav = new();
    private readonly Label _status = new() { Dock = DockStyle.Fill, ForeColor = Theme.Muted, TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(12, 0, 0, 0) };
    private readonly System.Windows.Forms.Timer _statusTimer = new() { Interval = 1500 };
    private ViewBase? _current;

    private readonly InvestigationView _investigation = new();
    private readonly TimelineView _timeline = new();
    private readonly ReportView _report = new();

    public MainForm()
    {
        Instance = this;
        Text = "Cyber Vault — File Security & Digital Forensics";
        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        var work = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1400, 880);
        Size = new Size(Math.Min(1400, work.Width - 20), Math.Min(880, work.Height - 20)); // always fits the screen
        MinimumSize = new Size(Math.Min(1100, work.Width - 20), Math.Min(680, work.Height - 20));
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Theme.Bg;
        ForeColor = Theme.Text;
        Font = Theme.Body;
        try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

        // --- sidebar
        var sidebar = new Panel { Dock = DockStyle.Left, Width = 236, BackColor = Theme.Sidebar };
        var logo = new Label
        {
            Text = "🔐 CYBER VAULT", Font = new Font("Segoe UI Semibold", 15f), ForeColor = Theme.Accent,
            AutoSize = false, Dock = DockStyle.Top, Height = 54, TextAlign = ContentAlignment.BottomLeft, Padding = new Padding(18, 0, 0, 2),
        };
        var tagline = new Label
        {
            Text = "File Security & Digital Forensics", UseMnemonic = false, ForeColor = Theme.Muted, AutoSize = false, Dock = DockStyle.Top,
            Height = 34, Padding = new Padding(20, 2, 0, 0),
        };
        var navPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false,
            BackColor = Theme.Sidebar, Padding = new Padding(0, 10, 0, 0),
        };
        var motto = new Label
        {
            Text = "Detect · Verify · Monitor\nInvestigate · Report", ForeColor = Theme.Muted, Dock = DockStyle.Bottom,
            Height = 52, TextAlign = ContentAlignment.MiddleCenter,
        };
        sidebar.Controls.Add(navPanel);
        sidebar.Controls.Add(motto);
        sidebar.Controls.Add(tagline);
        sidebar.Controls.Add(logo);
        navPanel.BringToFront();

        // --- views (sidebar order = workflow order)
        AddView(navPanel, "Dashboard", "  ◉   Dashboard", new DashboardView());
        AddView(navPanel, "File Security", "  ▣   File Security", new FileSecurityView());
        AddView(navPanel, "Integrity Checker", "  ✓   Integrity Checker", new IntegrityView());
        AddView(navPanel, "Activity Monitor", "  ◎   Activity Monitor", new MonitoringView());
        AddView(navPanel, "Audit Logs", "  ☰   Audit Logs", new AuditLogView());
        AddView(navPanel, "Investigation", "  ⌕   Investigation", _investigation);
        AddView(navPanel, "Timeline", "  ⧗   Forensic Timeline", _timeline);
        AddView(navPanel, "Reports", "  ⎙   Evidence Reports", _report);

        // --- status bar
        var statusBar = new Panel { Dock = DockStyle.Bottom, Height = 28, BackColor = Theme.Sidebar };
        statusBar.Controls.Add(_status);
        _statusTimer.Tick += (_, _) => UpdateStatus();

        Controls.Add(_content);
        Controls.Add(statusBar);
        Controls.Add(sidebar);
        _content.BringToFront();

        Load += (_, _) =>
        {
            AuditService.Log(Models.EventTypes.AppStarted, Models.Severity.Info, null,
                $"Cyber Vault started by {Environment.UserName} on {Environment.MachineName}.", Models.Sources.System);
            MonitorService.Initialize(); // resumes watchers that were active last time
            Navigate("Dashboard");
            UpdateStatus();
            _statusTimer.Start();
        };
        FormClosing += (_, _) =>
        {
            _statusTimer.Stop();
            MonitorService.Shutdown();
            AuditService.Log(Models.EventTypes.AppClosed, Models.Severity.Info, null, "Cyber Vault closed. Monitoring is paused until the next start.", Models.Sources.System);
        };
    }

    private void AddView(FlowLayoutPanel nav, string key, string label, ViewBase view)
    {
        var b = new Button
        {
            Text = label, Width = 236, Height = 44, FlatStyle = FlatStyle.Flat, TextAlign = ContentAlignment.MiddleLeft,
            BackColor = Theme.Sidebar, ForeColor = Theme.Text, Font = new Font("Segoe UI", 10.5f), Margin = new Padding(0),
            Cursor = Cursors.Hand, Padding = new Padding(10, 0, 0, 0), UseVisualStyleBackColor = false,
        };
        b.FlatAppearance.BorderSize = 0;
        b.FlatAppearance.MouseOverBackColor = Theme.PanelAlt;
        b.Click += (_, _) => Navigate(key);
        nav.Controls.Add(b);
        _nav[key] = b;

        view.Visible = false;
        _content.Controls.Add(view);
        _views[key] = view;
    }

    public void Navigate(string key)
    {
        if (!_views.TryGetValue(key, out var view)) return;
        foreach (var (k, b) in _nav)
        {
            bool on = k == key;
            b.BackColor = on ? Theme.PanelAlt : Theme.Sidebar;
            b.ForeColor = on ? Theme.Accent : Theme.Text;
            b.Font = new Font("Segoe UI", 10.5f, on ? FontStyle.Bold : FontStyle.Regular);
        }
        if (_current != null && _current != view) _current.Visible = false;
        view.Visible = true;
        view.BringToFront();
        _current = view;
        view.Activate();
    }

    public void OpenInvestigation(long id) { Navigate("Investigation"); _investigation.ShowCase(id); }
    public void OpenTimeline(long id) { Navigate("Timeline"); _timeline.ShowInvestigation(id); }
    public void OpenReport(long id) { Navigate("Reports"); _report.SelectInvestigation(id); }

    private void UpdateStatus()
    {
        int active = MonitorService.ActiveCount;
        _status.ForeColor = active > 0 ? Theme.Green : Theme.Muted;
        _status.Text = (active > 0 ? $"●  Monitoring ACTIVE — {active} watcher(s)" : "○  Monitoring stopped") +
                       $"     |     OS notifications this session: {MonitorService.EventsReceived}" +
                       $"     |     Database: {Database.DbPath}";
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _statusTimer.Dispose();
        base.Dispose(disposing);
    }
}
