using System.Drawing.Drawing2D;
using CyberVault.Data;
using CyberVault.Models;
using CyberVault.Services;

namespace CyberVault.UI.Views;

/// <summary>Module 6 — chronological forensic timeline with a visual time strip.</summary>
public sealed class TimelineView : ViewBase
{
    private readonly ComboBox _scope = Theme.Combo(300);
    private readonly ComboBox _type = Theme.Combo(190);
    private readonly TextBox _path = Theme.Input(170);
    private readonly DateTimePicker _from = Theme.DatePicker();
    private readonly DateTimePicker _to = Theme.DatePicker();
    private readonly CheckBox _metadata = Theme.Check("Include file-system timestamps", true);
    private readonly CheckBox _gaps = Theme.Check("Show monitoring gaps", true);
    private readonly DataGridView _grid = Theme.Grid(("Time", 14), ("Kind", 15), ("Event", 15), ("Path", 26), ("Details", 40));
    private readonly TimelineStrip _strip = new();
    private readonly Label _count = Theme.Label("", Theme.Muted);
    private const string AllEvents = "All recorded activity";
    private const string Any = "(any)";

    public TimelineView() : base("Forensic Timeline", "Recorded activity in chronological order. Observed facts are kept separate from metadata and inferences.")
    {
        var apply = Theme.Btn("Build Timeline", Theme.Accent);
        apply.Click += (_, _) => ForceRefresh();
        _scope.SelectedIndexChanged += (_, _) => { if (_scope.Focused) ForceRefresh(); };
        _path.KeyDown += (_, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; ForceRefresh(); } };
        _grid.CellDoubleClick += (_, _) =>
        {
            if (_grid.SelectedTag<TimelineItem>() is { AuditId: { } id } && AuditService.Get(id) is { } e)
                MessageBox.Show(FindForm(), $"{e.EventType}  ({e.Severity}, source: {e.Source})\n\n{Time.Local(e.TimestampUtc)}\n{e.Path}\n\n{e.Details}\n\nEntry hash: {e.EntryHash}",
                    $"Audit entry #{e.Id}");
        };
        _strip.ItemClicked += item => _grid.Reselect<TimelineItem>(t => ReferenceEquals(t, item));

        var legend = new FlowLayoutPanel { AutoSize = true, BackColor = Color.Transparent, Margin = new Padding(0) };
        foreach (var k in new[] { TimelineKinds.Observed, TimelineKinds.HashCheck, TimelineKinds.AppAction, TimelineKinds.Metadata, TimelineKinds.Inferred })
            legend.Controls.Add(Theme.Label("■ " + k, Theme.KindColor(k)));

        Body.Controls.Add(Theme.VStack(
            (Theme.Row(Theme.Label("Scope"), _scope, Theme.Label("Event"), _type, Theme.Label("Path contains"), _path), 0),
            (Theme.Row(Theme.Label("From"), _from, Theme.Label("To"), _to, _metadata, _gaps, apply, _count), 0),
            (legend, 0),
            (_strip, -1),
            (_grid, 100)));

        AppEvents.AuditLogged += _ => RequestRefresh();
        AppEvents.InvestigationsChanged += RequestRefresh;
    }

    /// <summary>Show the timeline for one investigation (called from the Investigation screen).</summary>
    public void ShowInvestigation(long id)
    {
        LoadScopes();
        foreach (var item in _scope.Items)
            if (item is Investigation i && i.Id == id) _scope.SelectedItem = item;
        ForceRefresh();
    }

    private void LoadScopes()
    {
        var current = _scope.SelectedItem;
        _scope.Items.Clear();
        _scope.Items.Add(AllEvents);
        foreach (var i in InvestigationService.GetAll()) _scope.Items.Add(i);
        _scope.SelectedItem = current is Investigation ci
            ? _scope.Items.Cast<object>().FirstOrDefault(o => o is Investigation i && i.Id == ci.Id) ?? AllEvents
            : AllEvents;

        var currentType = _type.SelectedItem as string;
        _type.Items.Clear();
        _type.Items.Add(Any);
        foreach (var t in AuditService.DistinctEventTypes()) _type.Items.Add(t);
        _type.Items.Add("FS_CREATED_TIME");
        _type.Items.Add("FS_MODIFIED_TIME");
        _type.SelectedItem = currentType != null && _type.Items.Contains(currentType) ? currentType : Any;
    }

    protected override void RefreshData()
    {
        LoadScopes();
        var inv = _scope.SelectedItem as Investigation;
        var filter = new AuditFilter
        {
            InvestigationId = inv?.Id,
            EventType = _type.SelectedItem as string is { } t && t != Any ? t : null,
            PathContains = string.IsNullOrWhiteSpace(_path.Text) ? null : _path.Text.Trim(),
            FromUtc = _from.Checked ? _from.Value.ToUniversalTime() : null,
            ToUtc = _to.Checked ? _to.Value.ToUniversalTime() : null,
            Limit = 3000,
        };
        var items = TimelineService.Build(filter, _metadata.Checked, _gaps.Checked);

        _grid.Rows.Clear();
        foreach (var i in items)
        {
            var row = _grid.AddRow(i, Time.Local(i.TimestampUtc), i.Kind, i.EventType, i.Path, i.Details);
            row.Tint(1, Theme.KindColor(i.Kind), bold: true);
            row.Tint(2, Theme.SeverityColor(i.Severity));
        }
        _strip.SetItems(items);
        _count.Text = $"{items.Count} timeline entr{(items.Count == 1 ? "y" : "ies")}" +
                      (items.Count > 0 ? $" · {Time.Local(items[0].TimestampUtc)} → {Time.Local(items[^1].TimestampUtc)}" : "");
        try { if (_grid.Rows.Count > 0) _grid.FirstDisplayedScrollingRowIndex = _grid.Rows.Count - 1; } // newest at the bottom
        catch (InvalidOperationException) { /* grid not laid out yet */ }
    }
}

/// <summary>
/// Horizontal time axis: each event is a dot positioned by its timestamp and coloured by kind;
/// critical events are drawn larger. Clicking a dot selects the event in the grid.
/// </summary>
public sealed class TimelineStrip : Control
{
    private List<TimelineItem> _items = [];
    private readonly List<(RectangleF Hit, TimelineItem Item)> _hits = [];
    private readonly ToolTip _tip = new();
    private TimelineItem? _hover;
    public event Action<TimelineItem>? ItemClicked;

    public TimelineStrip()
    {
        Height = 96;
        DoubleBuffered = true;
        BackColor = Theme.Panel;
        Margin = new Padding(0, 4, 0, 10);
        Cursor = Cursors.Hand;
    }

    public void SetItems(List<TimelineItem> items) { _items = items; Invalidate(); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(BackColor);
        _hits.Clear();
        using var muted = new SolidBrush(Theme.Muted);
        if (_items.Count == 0)
        {
            g.DrawString("No events to display.", Theme.Body, muted, 16, Height / 2f - 8);
            return;
        }

        float left = 20, right = Width - 20, axisY = Height - 30;
        var min = _items.Min(i => i.TimestampUtc);
        var max = _items.Max(i => i.TimestampUtc);
        double span = Math.Max(1, (max - min).TotalSeconds);
        using var axis = new Pen(Theme.Border, 2);
        g.DrawLine(axis, left, axisY, right, axisY);

        // Five tick labels along the axis.
        for (int t = 0; t <= 4; t++)
        {
            float x = left + (right - left) * t / 4f;
            var when = min.AddSeconds(span * t / 4);
            g.DrawLine(axis, x, axisY - 4, x, axisY + 4);
            var label = when.ToLocalTime().ToString(span > 86400 * 2 ? "MM-dd HH:mm" : "HH:mm:ss");
            var size = g.MeasureString(label, Theme.Body);
            g.DrawString(label, Theme.Body, muted, Math.Clamp(x - size.Width / 2, 0, Width - size.Width), axisY + 6);
        }

        // Stack dots that land on the same pixel column so bursts stay visible.
        var stack = new Dictionary<int, int>();
        foreach (var item in _items)
        {
            float x = left + (float)((item.TimestampUtc - min).TotalSeconds / span) * (right - left);
            int col = (int)(x / 6);
            stack.TryGetValue(col, out int level);
            stack[col] = level + 1;
            float r = item.Severity == Severity.Critical ? 6 : item.Severity == Severity.Warning ? 5 : 4;
            float y = axisY - 12 - Math.Min(level, 6) * 9;
            var color = item.Severity == Severity.Critical ? Theme.Red : Theme.KindColor(item.Kind);
            using var b = new SolidBrush(color);
            g.FillEllipse(b, x - r, y - r, r * 2, r * 2);
            if (ReferenceEquals(item, _hover))
            {
                using var ring = new Pen(Color.White, 2);
                g.DrawEllipse(ring, x - r - 2, y - r - 2, r * 2 + 4, r * 2 + 4);
            }
            _hits.Add((new RectangleF(x - r - 2, y - r - 2, r * 2 + 4, r * 2 + 4), item));
        }
    }

    private TimelineItem? HitTest(Point p)
    {
        for (int i = _hits.Count - 1; i >= 0; i--)
            if (_hits[i].Hit.Contains(p)) return _hits[i].Item;
        return null;
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        var hit = HitTest(e.Location);
        if (ReferenceEquals(hit, _hover)) return;
        _hover = hit;
        _tip.SetToolTip(this, hit == null ? "" : $"{Time.Local(hit.TimestampUtc)}  {hit.EventType}\n{hit.Path}");
        Invalidate();
    }

    protected override void OnMouseClick(MouseEventArgs e)
    {
        if (HitTest(e.Location) is { } item) ItemClicked?.Invoke(item);
    }

    protected override void OnResize(EventArgs e) { base.OnResize(e); Invalidate(); }

    protected override void Dispose(bool disposing)
    {
        if (disposing) _tip.Dispose();
        base.Dispose(disposing);
    }
}
