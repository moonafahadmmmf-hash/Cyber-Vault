using System.Diagnostics;
using CyberVault.Data;
using CyberVault.Models;
using CyberVault.Services;

namespace CyberVault.UI.Views;

/// <summary>Module 1 — select files/folders to protect and inspect their OS metadata.</summary>
public sealed class FileSecurityView : ViewBase
{
    private readonly DataGridView _files = Theme.Grid(("Name", 22), ("Folder", 34), ("Size", 10), ("Last modified", 16), ("Owner", 18), ("Status", 11));
    private readonly DataGridView _details = Theme.Grid(("Property", 35), ("Value", 65));
    private readonly CheckBox _autoBaseline = Theme.Check("Create SHA-256 baseline when adding", true);
    private readonly Label _count = Theme.Label("", Theme.Muted);

    public FileSecurityView() : base("File Security", "Select the files and folders to protect. Cyber Vault records their metadata and (optionally) a SHA-256 baseline.")
    {
        _details.MultiSelect = false;
        _details.Columns[1].DefaultCellStyle.WrapMode = DataGridViewTriState.True;
        _details.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;

        var addFiles = Theme.Btn("+ Add Files…", Theme.Accent);
        var addFolder = Theme.Btn("+ Add Folder…", Theme.Accent);
        var remove = Theme.Btn("Remove from Vault");
        var refresh = Theme.Btn("Refresh Metadata");
        var monitorFile = Theme.Btn("Monitor This File");
        var monitorFolder = Theme.Btn("Monitor Its Folder");
        var open = Theme.Btn("Open Location");

        addFiles.Click += async (_, _) => await AddFiles();
        addFolder.Click += async (_, _) => await AddFolder();
        remove.Click += (_, _) => Remove();
        refresh.Click += async (_, _) =>
        {
            var sel = _files.SelectedTags<VaultFile>();
            var targets = sel.Count > 0 ? sel : VaultService.GetAll();
            await RunBusy(() => { foreach (var f in targets) VaultService.UpdateMetadata(f.Id); return true; });
            ForceRefresh();
        };
        monitorFile.Click += (_, _) => Monitor(folder: false);
        monitorFolder.Click += (_, _) => Monitor(folder: true);
        open.Click += (_, _) =>
        {
            if (_files.SelectedTag<VaultFile>() is { } f)
                Process.Start("explorer.exe", File.Exists(f.Path) ? $"/select,\"{f.Path}\"" : $"\"{f.Folder}\"");
        };
        _files.SelectionChanged += (_, _) => ShowDetails();

        var split = Theme.Split(_files,
            Theme.VStack((Theme.SectionTitle("File details (from the operating system)"), 0), (_details, 100)),
            0.62, Orientation.Vertical);

        Body.Controls.Add(Theme.VStack(
            (Theme.Row(addFiles, addFolder, _autoBaseline), 0),
            (Theme.Row(remove, refresh, monitorFile, monitorFolder, open, _count), 0),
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
            var row = _files.AddRow(f, f.Name, f.Folder, FileMetadataService.FormatSize(f.Size), Time.Local(f.ModifiedUtc), f.Owner ?? "—", f.Status);
            row.Tint(5, Theme.StatusColor(f.Status), bold: true);
        }
        _count.Text = $"{all.Count} protected file(s)";
        if (selected.HasValue) _files.Reselect<VaultFile>(f => f.Id == selected);
        ShowDetails();
    }

    private void ShowDetails()
    {
        _details.Rows.Clear();
        if (_files.SelectedTag<VaultFile>() is not { } f) return;
        f = VaultService.Get(f.Id) ?? f;
        bool exists = File.Exists(f.Path);
        void Add(string k, string? v, Color? c = null)
        {
            var row = _details.AddRow(k, k, v ?? "—");
            if (c.HasValue) row.Tint(1, c.Value, bold: true);
        }
        Add("Name", f.Name);
        Add("Full path", f.Path);
        Add("Exists on disk", exists ? "Yes" : "NO — file not found", exists ? Theme.Green : Theme.Red);
        Add("Size", $"{FileMetadataService.FormatSize(f.Size)} ({f.Size:N0} bytes)");
        Add("Created", Time.Local(f.CreatedUtc));
        Add("Last modified", Time.Local(f.ModifiedUtc));
        Add("Last accessed", Time.Local(f.AccessedUtc));
        Add("Attributes", f.Attributes);
        Add("Owner (NTFS ACL)", f.Owner);
        Add("Added to vault", Time.Local(f.AddedUtc));
        Add("Integrity status", f.Status, Theme.StatusColor(f.Status));
        Add("Baseline SHA-256", f.BaselineHash);
        Add("Baseline taken", Time.Local(f.BaselineUtc));
        Add("Last computed SHA-256", f.LastHash);
        Add("Last check", Time.Local(f.LastCheckUtc));
        foreach (DataGridViewRow r in _details.Rows)
            if (((string)r.Tag!).Contains("SHA-256")) r.Cells[1].Style.Font = Theme.Mono;
    }

    private async Task AddFiles()
    {
        using var ofd = new OpenFileDialog { Multiselect = true, Title = "Select files to protect" };
        if (ofd.ShowDialog(FindForm()) != DialogResult.OK) return;
        bool baseline = _autoBaseline.Checked;
        var errors = await RunBusy(() =>
        {
            var errs = new List<string>();
            foreach (var p in ofd.FileNames)
            {
                try { VaultService.AddFile(p, baseline); }
                catch (Exception ex) { errs.Add($"{Path.GetFileName(p)}: {ex.Message}"); }
            }
            return errs;
        });
        ForceRefresh();
        if (errors is { Count: > 0 }) Warn("Some files could not be added:\n\n" + string.Join("\n", errors.Take(15)));
    }

    private async Task AddFolder()
    {
        using var fbd = new FolderBrowserDialog { Description = "Select a folder to protect", UseDescriptionForTitle = true };
        if (fbd.ShowDialog(FindForm()) != DialogResult.OK) return;
        var ans = MessageBox.Show(FindForm(), "Include files in subfolders too?", "Add Folder",
            MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
        if (ans == DialogResult.Cancel) return;
        bool baseline = _autoBaseline.Checked;
        var r = await RunBusy(() => VaultService.AddFolder(fbd.SelectedPath, ans == DialogResult.Yes, baseline));
        ForceRefresh();
        if (r.Errors == null) return;
        Info($"{r.Added} file(s) added, {r.Skipped} already in the vault." +
             (r.Errors.Count > 0 ? $"\n\n{r.Errors.Count} error(s):\n" + string.Join("\n", r.Errors.Take(10)) : ""));
        if (Confirm("Also start real-time monitoring of this folder?"))
            StartMonitor(fbd.SelectedPath, isFile: false, ans == DialogResult.Yes);
    }

    private void Remove()
    {
        var sel = _files.SelectedTags<VaultFile>();
        if (sel.Count == 0) return;
        if (!Confirm($"Remove {sel.Count} file(s) from the vault?\n\nThe files on disk are NOT deleted. Their audit history is kept.")) return;
        foreach (var f in sel) VaultService.Remove(f.Id);
        ForceRefresh();
    }

    private void Monitor(bool folder)
    {
        if (_files.SelectedTag<VaultFile>() is not { } f) { Info("Select a file first."); return; }
        StartMonitor(folder ? f.Folder : f.Path, isFile: !folder, includeSubdirs: false);
    }

    private void StartMonitor(string path, bool isFile, bool includeSubdirs)
    {
        try
        {
            var t = MonitorService.AddTarget(path, isFile, includeSubdirs);
            MonitorService.Start(t.Id);
            Info($"Real-time monitoring started:\n{path}\n\nSee the Activity Monitor screen for live events.");
        }
        catch (Exception ex) { ShowError(ex); }
    }
}
