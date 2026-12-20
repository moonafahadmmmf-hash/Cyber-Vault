namespace CyberVault.UI;

/// <summary>
/// Base class for every module screen: title header, body area, thread-safe UI updates,
/// debounced refresh, and a helper to run slow work off the UI thread.
/// </summary>
public class ViewBase : UserControl
{
    protected Panel Body { get; }
    private readonly System.Windows.Forms.Timer _refreshTimer = new() { Interval = 400 };
    private bool _dirty = true;

    public string ViewTitle { get; }

    protected ViewBase(string title, string subtitle)
    {
        ViewTitle = title;
        Dock = DockStyle.Fill;
        BackColor = Theme.Bg;
        ForeColor = Theme.Text;
        Font = Theme.Body;
        Padding = new Padding(26, 18, 26, 14);

        Body = new Panel { Dock = DockStyle.Fill, BackColor = Color.Transparent, Padding = new Padding(0, 10, 0, 0) };
        var header = new Panel { Dock = DockStyle.Top, Height = 66, BackColor = Color.Transparent };
        var t = new Label { Text = title, Font = Theme.Title, ForeColor = Theme.Text, AutoSize = true, Location = new Point(0, 0) };
        var s = new Label { Text = subtitle, ForeColor = Theme.Muted, AutoSize = true, Location = new Point(2, 40) };
        header.Controls.Add(t);
        header.Controls.Add(s);

        Controls.Add(Body);
        Controls.Add(header);
        Body.BringToFront(); // fill control must be docked last

        _refreshTimer.Tick += (_, _) =>
        {
            _refreshTimer.Stop();
            if (Visible) { _dirty = false; SafeRefresh(); }
        };
    }

    /// <summary>Reload the screen's data from the database.</summary>
    protected virtual void RefreshData() { }

    /// <summary>Called by the main form whenever the screen is shown.</summary>
    public void Activate()
    {
        if (_dirty) { _dirty = false; SafeRefresh(); }
    }

    /// <summary>Thread-safe: may be called from the monitor thread. Coalesces bursts of updates.</summary>
    protected void RequestRefresh()
    {
        Post(() =>
        {
            _dirty = true;
            if (Visible) { _refreshTimer.Stop(); _refreshTimer.Start(); }
        });
    }

    protected void ForceRefresh() { _dirty = false; SafeRefresh(); }

    private void SafeRefresh()
    {
        try { RefreshData(); }
        catch (Exception ex) { ShowError(ex); }
    }

    /// <summary>Runs an action on the UI thread (no-op if the control is gone).</summary>
    protected void Post(Action a)
    {
        if (IsDisposed || !IsHandleCreated) return;
        if (InvokeRequired) BeginInvoke(a); else a();
    }

    /// <summary>Runs slow work (hashing, copying) on a worker thread while showing a busy cursor.</summary>
    protected async Task<T?> RunBusy<T>(Func<T> work)
    {
        var form = FindForm();
        UseWaitCursor = true;
        Enabled = false;
        try { return await Task.Run(work); }
        catch (Exception ex) { ShowError(ex); return default; }
        finally { Enabled = true; UseWaitCursor = false; form?.Activate(); }
    }

    protected void ShowError(Exception ex) =>
        MessageBox.Show(FindForm(), ex.Message, "Cyber Vault", MessageBoxButtons.OK, MessageBoxIcon.Error);

    protected void Info(string msg, string caption = "Cyber Vault") =>
        MessageBox.Show(FindForm(), msg, caption, MessageBoxButtons.OK, MessageBoxIcon.Information);

    protected void Warn(string msg, string caption = "Cyber Vault") =>
        MessageBox.Show(FindForm(), msg, caption, MessageBoxButtons.OK, MessageBoxIcon.Warning);

    protected bool Confirm(string msg, string caption = "Cyber Vault") =>
        MessageBox.Show(FindForm(), msg, caption, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;

    protected override void Dispose(bool disposing)
    {
        if (disposing) _refreshTimer.Dispose();
        base.Dispose(disposing);
    }
}
