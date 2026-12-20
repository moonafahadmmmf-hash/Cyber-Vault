using System.Reflection;
using CyberVault.Models;

namespace CyberVault.UI;

/// <summary>Dark "cyber" theme plus small factory helpers so every screen looks consistent.</summary>
public static class Theme
{
    public static readonly Color Bg = Color.FromArgb(12, 16, 27);
    public static readonly Color Sidebar = Color.FromArgb(16, 21, 35);
    public static readonly Color Panel = Color.FromArgb(21, 27, 43);
    public static readonly Color PanelAlt = Color.FromArgb(29, 37, 57);
    public static readonly Color RowAlt = Color.FromArgb(25, 32, 50);
    public static readonly Color Border = Color.FromArgb(46, 57, 82);
    public static readonly Color Text = Color.FromArgb(226, 232, 240);
    public static readonly Color Muted = Color.FromArgb(139, 151, 175);
    public static readonly Color Accent = Color.FromArgb(0, 194, 255);
    public static readonly Color Selection = Color.FromArgb(0, 86, 128);
    public static readonly Color Green = Color.FromArgb(34, 197, 94);
    public static readonly Color Amber = Color.FromArgb(245, 158, 11);
    public static readonly Color Red = Color.FromArgb(239, 68, 68);
    public static readonly Color Purple = Color.FromArgb(168, 85, 247);

    public static readonly Font Body = new("Segoe UI", 9.75f);
    public static readonly Font Bold = new("Segoe UI Semibold", 9.75f);
    public static readonly Font Title = new("Segoe UI Semibold", 18f);
    public static readonly Font Section = new("Segoe UI Semibold", 11f);
    public static readonly Font Big = new("Segoe UI Semibold", 22f);
    public static readonly Font Mono = new("Consolas", 9.75f);

    public static Color SeverityColor(string? sev) => sev switch
    {
        Severity.Critical => Red,
        Severity.Warning => Amber,
        _ => Text,
    };

    public static Color StatusColor(string? status) => status switch
    {
        FileStatus.Intact => Green,
        FileStatus.Modified => Red,
        FileStatus.Missing => Amber,
        FileStatus.Error => Amber,
        _ => Muted,
    };

    public static Color KindColor(string? kind) => kind switch
    {
        TimelineKinds.Observed => Accent,
        TimelineKinds.HashCheck => Green,
        TimelineKinds.Metadata => Amber,
        TimelineKinds.Inferred => Purple,
        _ => Muted,
    };

    // ------------------------------------------------------------------ factories

    public static Button Btn(string text, Color? accent = null)
    {
        var b = new Button
        {
            Text = text,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlatStyle = FlatStyle.Flat,
            BackColor = PanelAlt,
            ForeColor = Text,
            Font = Body,
            Padding = new Padding(10, 4, 10, 4),
            Margin = new Padding(0, 0, 8, 8),
            Cursor = Cursors.Hand,
            UseVisualStyleBackColor = false,
        };
        b.FlatAppearance.BorderColor = accent ?? Border;
        b.FlatAppearance.MouseOverBackColor = Color.FromArgb(40, 52, 78);
        b.FlatAppearance.MouseDownBackColor = Selection;
        if (accent.HasValue) b.ForeColor = accent.Value;
        return b;
    }

    public static Label Label(string text, Color? color = null, Font? font = null) => new()
    {
        Text = text,
        AutoSize = true,
        ForeColor = color ?? Text,
        Font = font ?? Body,
        Margin = new Padding(0, 6, 8, 6),
        BackColor = Color.Transparent,
    };

    /// <summary>Wrapping explanatory text that fills the width of its container.</summary>
    public static Label Hint(string text) => new()
    {
        Text = text,
        AutoSize = false,
        Dock = DockStyle.Fill,
        ForeColor = Muted,
        Font = Body,
        Height = 48,
        Padding = new Padding(0),
        UseMnemonic = false,
        BackColor = Color.Transparent,
    };

    public static TextBox Input(int width = 200, bool multiline = false)
    {
        var t = new TextBox
        {
            Width = width,
            BackColor = PanelAlt,
            ForeColor = Text,
            BorderStyle = BorderStyle.FixedSingle,
            Font = Body,
            Margin = new Padding(0, 2, 8, 8),
            Multiline = multiline,
        };
        if (multiline) t.ScrollBars = ScrollBars.Vertical;
        return t;
    }

    public static ComboBox Combo(int width = 180)
    {
        return new ComboBox
        {
            Width = width,
            DropDownStyle = ComboBoxStyle.DropDownList,
            FlatStyle = FlatStyle.Flat,
            BackColor = PanelAlt,
            ForeColor = Text,
            Font = Body,
            Margin = new Padding(0, 2, 8, 8),
        };
    }

    public static CheckBox Check(string text, bool isChecked = false) => new()
    {
        Text = text,
        Checked = isChecked,
        AutoSize = true,
        ForeColor = Text,
        Font = Body,
        Margin = new Padding(0, 6, 12, 8),
        BackColor = Color.Transparent,
    };

    public static DateTimePicker DatePicker() => new()
    {
        Format = DateTimePickerFormat.Custom,
        CustomFormat = "yyyy-MM-dd HH:mm",
        Width = 172,
        ShowCheckBox = true,
        Checked = false,
        Margin = new Padding(0, 2, 8, 8),
        CalendarMonthBackground = PanelAlt,
    };

    /// <summary>A wrapping row of controls (toolbars, filter bars).</summary>
    public static FlowLayoutPanel Row(params Control[] items)
    {
        var p = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill,
            WrapContents = true,
            BackColor = Color.Transparent,
            Margin = new Padding(0),
            Padding = new Padding(0, 0, 0, 2),
        };
        p.Controls.AddRange(items);
        return p;
    }

    /// <summary>
    /// Vertical layout. Size 0 = fit content, negative = the control's own fixed Height,
    /// positive = percentage of the remaining height.
    /// </summary>
    public static TableLayoutPanel VStack(params (Control Control, float Percent)[] rows)
    {
        var t = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = rows.Length,
            BackColor = Color.Transparent,
            Margin = new Padding(0),
            Padding = new Padding(0),
        };
        t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < rows.Length; i++)
        {
            var (c, pct) = rows[i];
            t.RowStyles.Add(pct < 0 ? new RowStyle(SizeType.Absolute, c.Height)      // fixed: use the control's height
                           : pct == 0 ? new RowStyle(SizeType.AutoSize)
                           : new RowStyle(SizeType.Percent, pct));
            c.Dock = DockStyle.Fill;
            t.Controls.Add(c, 0, i);
        }
        return t;
    }

    /// <summary>Resizable two-pane layout. The splitter is placed at <paramref name="ratio"/> once the control has a real size.</summary>
    public static SplitContainer Split(Control first, Control second, double ratio, Orientation orientation)
    {
        var s = new SplitContainer
        {
            Dock = DockStyle.Fill, Orientation = orientation, BackColor = Bg, SplitterWidth = 8, Margin = new Padding(0),
        };
        s.Panel1.Controls.Add(first);
        s.Panel2.Controls.Add(second);
        first.Dock = second.Dock = DockStyle.Fill;
        bool placed = false;
        s.SizeChanged += (_, _) =>
        {
            int total = orientation == Orientation.Vertical ? s.Width : s.Height;
            if (placed || total < 300) return;
            placed = true;
            try { s.SplitterDistance = (int)(total * ratio); } catch (Exception) { /* too small yet */ }
        };
        return s;
    }

    public static Label SectionTitle(string text) => new()
    {
        Text = text,
        AutoSize = true,
        ForeColor = Accent,
        Font = Section,
        Margin = new Padding(0, 10, 0, 6),
        BackColor = Color.Transparent,
    };

    // ------------------------------------------------------------------ grids

    public static DataGridView Grid(params (string Header, float Weight)[] columns)
    {
        var g = new DataGridView
        {
            Dock = DockStyle.Fill,
            BackgroundColor = Panel,
            BorderStyle = BorderStyle.None,
            GridColor = Border,
            CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal,
            ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None,
            EnableHeadersVisualStyles = false,
            RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            MultiSelect = true,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AllowUserToResizeRows = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing,
            ColumnHeadersHeight = 34,
            Font = Body,
            Margin = new Padding(0, 0, 0, 8),
        };
        g.RowTemplate.Height = 28;
        g.ColumnHeadersDefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = PanelAlt, ForeColor = Accent, Font = Bold,
            SelectionBackColor = PanelAlt, SelectionForeColor = Accent,
            Padding = new Padding(6, 0, 0, 0),
        };
        g.DefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = Panel, ForeColor = Text, SelectionBackColor = Selection, SelectionForeColor = Color.White,
            Padding = new Padding(6, 0, 4, 0), WrapMode = DataGridViewTriState.False,
        };
        g.AlternatingRowsDefaultCellStyle = new DataGridViewCellStyle { BackColor = RowAlt };

        foreach (var (header, weight) in columns)
            g.Columns.Add(new DataGridViewTextBoxColumn
            {
                HeaderText = header, FillWeight = weight, SortMode = DataGridViewColumnSortMode.Automatic, MinimumWidth = 40,
            });

        // Double buffering removes flicker when rows are added quickly by the monitor.
        typeof(DataGridView).GetProperty("DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic)?.SetValue(g, true);
        return g;
    }

    /// <summary>Adds a row whose Tag is the model object, optionally coloring one cell.</summary>
    public static DataGridViewRow AddRow(this DataGridView g, object tag, params object?[] values)
    {
        int i = g.Rows.Add(values.Select(v => v ?? "").ToArray());
        var row = g.Rows[i];
        row.Tag = tag;
        return row;
    }

    public static void Tint(this DataGridViewRow row, int cell, Color color, bool bold = false)
    {
        row.Cells[cell].Style.ForeColor = color;
        row.Cells[cell].Style.SelectionForeColor = color == Text ? Color.White : color;
        if (bold) row.Cells[cell].Style.Font = Bold;
    }

    public static T? SelectedTag<T>(this DataGridView g) where T : class =>
        g.SelectedRows.Count > 0 ? g.SelectedRows[0].Tag as T : g.CurrentRow?.Tag as T;

    public static List<T> SelectedTags<T>(this DataGridView g) where T : class =>
        g.SelectedRows.Cast<DataGridViewRow>().Select(r => r.Tag).OfType<T>().ToList();

    /// <summary>Re-selects the row whose tag matches after a refresh.</summary>
    public static void Reselect<T>(this DataGridView g, Func<T, bool> match) where T : class
    {
        foreach (DataGridViewRow r in g.Rows)
            if (r.Tag is T t && match(t))
            {
                g.ClearSelection();
                r.Selected = true;
                try { g.CurrentCell = r.Cells[0]; } catch { }
                return;
            }
    }
}
