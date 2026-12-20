using CyberVault.Models;
using CyberVault.Services;

namespace CyberVault.UI;

/// <summary>Dark themed dialog with OK / Cancel buttons.</summary>
public class DialogBase : Form
{
    protected Panel Content { get; }
    protected Button OkButton { get; }

    protected DialogBase(string title, int width, int height, string okText = "OK")
    {
        Text = title;
        AutoScaleDimensions = new SizeF(96F, 96F);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(width, height);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Theme.Bg;
        ForeColor = Theme.Text;
        Font = Theme.Body;
        Padding = new Padding(18);

        Content = new Panel { Dock = DockStyle.Fill, BackColor = Color.Transparent };
        OkButton = Theme.Btn(okText, Theme.Accent);
        var cancel = Theme.Btn("Cancel");
        OkButton.Click += (_, _) => { if (ValidateInput()) { DialogResult = DialogResult.OK; Close(); } };
        cancel.DialogResult = DialogResult.Cancel;
        CancelButton = cancel;

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom, FlowDirection = FlowDirection.RightToLeft, AutoSize = true,
            Padding = new Padding(0, 10, 0, 0), BackColor = Color.Transparent,
        };
        buttons.Controls.Add(cancel);
        buttons.Controls.Add(OkButton);
        Controls.Add(Content);
        Controls.Add(buttons);
        Content.BringToFront();
    }

    protected virtual bool ValidateInput() => true;
}

/// <summary>Create a new investigation case.</summary>
public sealed class NewInvestigationDialog : DialogBase
{
    private readonly TextBox _title = Theme.Input(440);
    private readonly TextBox _desc = Theme.Input(440, multiline: true);
    private readonly TextBox _analyst = Theme.Input(440);

    public string CaseTitle => _title.Text.Trim();
    public string Description => _desc.Text.Trim();
    public string Analyst => _analyst.Text.Trim();

    public NewInvestigationDialog(string? suggestedTitle = null) : base("New Investigation", 480, 330, "Create Case")
    {
        _desc.Height = 100;
        _title.Text = suggestedTitle ?? "";
        _analyst.Text = Environment.UserName;
        var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, BackColor = Color.Transparent };
        flow.Controls.AddRange([
            Theme.Label("Case title *"), _title,
            Theme.Label("Description / reason for investigation"), _desc,
            Theme.Label("Analyst"), _analyst,
        ]);
        Content.Controls.Add(flow);
        AcceptButton = OkButton;
    }

    protected override bool ValidateInput()
    {
        if (CaseTitle.Length > 0) return true;
        MessageBox.Show(this, "Please enter a case title.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        return false;
    }
}

/// <summary>Choose an open investigation, or create a new one (Activity-to-Investigation).</summary>
public sealed class PickInvestigationDialog : DialogBase
{
    private readonly ComboBox _cases = Theme.Combo(440);
    private readonly RadioButton _existing = new() { Text = "Add to an existing open investigation", AutoSize = true, Checked = true, ForeColor = Theme.Text };
    private readonly RadioButton _new = new() { Text = "Open a new investigation", AutoSize = true, ForeColor = Theme.Text };
    private readonly TextBox _title = Theme.Input(440);

    public long? InvestigationId { get; private set; }

    public PickInvestigationDialog(string suggestedTitle) : base("Send to Investigation", 480, 250, "Send")
    {
        var open = InvestigationService.GetAll().Where(i => i.Status == "Open").ToList();
        _cases.Items.AddRange(open.ToArray<object>());
        if (open.Count > 0) _cases.SelectedIndex = 0; else { _new.Checked = true; _existing.Enabled = false; }
        _title.Text = suggestedTitle;
        _cases.Enabled = _existing.Checked;
        _title.Enabled = _new.Checked;
        _existing.CheckedChanged += (_, _) => { _cases.Enabled = _existing.Checked; _title.Enabled = _new.Checked; };

        var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, BackColor = Color.Transparent };
        flow.Controls.AddRange([_existing, _cases, _new, _title]);
        Content.Controls.Add(flow);
    }

    protected override bool ValidateInput()
    {
        if (_existing.Checked)
        {
            if (_cases.SelectedItem is Investigation inv) { InvestigationId = inv.Id; return true; }
            MessageBox.Show(this, "Choose an investigation.", Text);
            return false;
        }
        if (string.IsNullOrWhiteSpace(_title.Text)) { MessageBox.Show(this, "Enter a title for the new case.", Text); return false; }
        InvestigationId = InvestigationService.Create(_title.Text, "Opened from a security alert.", Environment.UserName).Id;
        return true;
    }
}

/// <summary>Multi-select files from the vault.</summary>
public sealed class PickVaultFilesDialog : DialogBase
{
    private readonly DataGridView _grid = Theme.Grid(("File", 30), ("Folder", 45), ("Status", 15));
    public List<VaultFile> Selected { get; private set; } = [];

    public PickVaultFilesDialog() : base("Link Vault Files as Evidence", 760, 460, "Link Selected")
    {
        foreach (var f in VaultService.GetAll())
            _grid.AddRow(f, f.Name, f.Folder, f.Status).Tint(2, Theme.StatusColor(f.Status));
        Content.Controls.Add(Theme.VStack(
            (Theme.Label("Select one or more protected files (Ctrl/Shift + click for multiple):", Theme.Muted), 0),
            (_grid, 100)));
    }

    protected override bool ValidateInput()
    {
        Selected = _grid.SelectedTags<VaultFile>();
        if (Selected.Count > 0) return true;
        MessageBox.Show(this, "Select at least one file. Add files on the File Security screen first if the list is empty.", Text);
        return false;
    }
}

/// <summary>Calculate the SHA-256 of any file and compare it with an expected value.</summary>
public sealed class HashToolDialog : DialogBase
{
    private readonly TextBox _path = Theme.Input(520);
    private readonly TextBox _hash = Theme.Input(620);
    private readonly TextBox _expected = Theme.Input(620);
    private readonly Label _result = Theme.Label("", Theme.Muted, Theme.Section);

    public HashToolDialog() : base("SHA-256 Hash Tool", 660, 300, "Close")
    {
        _path.ReadOnly = _hash.ReadOnly = true;
        _hash.Font = _expected.Font = Theme.Mono;
        var browse = Theme.Btn("Choose File…", Theme.Accent);
        var compare = Theme.Btn("Compare");
        var copy = Theme.Btn("Copy Hash");
        browse.Click += async (_, _) =>
        {
            using var ofd = new OpenFileDialog { Title = "Choose a file to hash" };
            if (ofd.ShowDialog(this) != DialogResult.OK) return;
            _path.Text = ofd.FileName;
            _hash.Text = "Calculating…";
            try { _hash.Text = await Task.Run(() => HashService.ComputeFileHash(ofd.FileName)); }
            catch (Exception ex) { _hash.Text = ""; MessageBox.Show(this, ex.Message, Text); }
            DoCompare();
        };
        compare.Click += (_, _) => DoCompare();
        copy.Click += (_, _) => { if (_hash.Text.Length == 64) Clipboard.SetText(_hash.Text); };

        var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, BackColor = Color.Transparent };
        flow.Controls.AddRange([
            Theme.Row(browse, _path),
            Theme.Label("SHA-256"), _hash,
            Theme.Label("Expected hash (optional — paste to compare)"), _expected,
            Theme.Row(compare, copy, _result),
        ]);
        Content.Controls.Add(flow);
    }

    private void DoCompare()
    {
        var exp = _expected.Text.Trim();
        if (exp.Length == 0 || _hash.Text.Length != 64) { _result.Text = ""; return; }
        bool ok = string.Equals(exp, _hash.Text, StringComparison.OrdinalIgnoreCase);
        _result.Text = ok ? "✔ MATCH — content identical" : "✖ MISMATCH — content differs";
        _result.ForeColor = ok ? Theme.Green : Theme.Red;
    }
}
