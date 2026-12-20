using CyberVault.Data;
using CyberVault.UI;

namespace CyberVault;

static class Program
{
    /// <summary>
    /// Entry point. Optional argument: --data "folder" to keep the database and evidence store
    /// somewhere other than the default VaultData folder next to the executable.
    /// </summary>
    [STAThread]
    static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) =>
            MessageBox.Show(e.Exception.Message, "Cyber Vault — unexpected error", MessageBoxButtons.OK, MessageBoxIcon.Error);

        string? dataDir = null;
        int i = Array.FindIndex(args, a => a.Equals("--data", StringComparison.OrdinalIgnoreCase));
        if (i >= 0 && i + 1 < args.Length) dataDir = args[i + 1];

        try { Database.Initialize(dataDir); }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not open the Cyber Vault database:\n\n{ex.Message}", "Cyber Vault", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        Application.Run(new MainForm());
    }
}
