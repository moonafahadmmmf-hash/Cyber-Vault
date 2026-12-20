using CyberVault.Models;

namespace CyberVault.Services;

/// <summary>
/// Simple in-process event bus. Events may be raised from the background
/// monitoring thread, so UI subscribers must marshal back to the UI thread.
/// </summary>
public static class AppEvents
{
    public static event Action<AuditEntry>? AuditLogged;
    public static event Action? VaultChanged;
    public static event Action? MonitorsChanged;
    public static event Action? InvestigationsChanged;

    internal static void RaiseAudit(AuditEntry e) => AuditLogged?.Invoke(e);
    internal static void RaiseVault() => VaultChanged?.Invoke();
    internal static void RaiseMonitors() => MonitorsChanged?.Invoke();
    internal static void RaiseInvestigations() => InvestigationsChanged?.Invoke();
}
