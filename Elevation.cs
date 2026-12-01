using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Orbit;

/// <summary>
/// Orbit runs in two editions from one source tree:
/// - Standard (Microsoft Store, asInvoker): data lives in %LOCALAPPDATA%\OrbitVirusScanner and scans use the user's token.
/// - Elevated (GitHub, requireAdministrator): data lives in %ProgramData%\OrbitVirusScanner, locked down so only
///   Administrators and SYSTEM can write. An elevated process must never run engines from a user-writable folder,
///   otherwise any user-level program could swap clamscan.exe and gain administrator rights.
/// </summary>
internal static class Elevation
{
    public static bool IsElevated { get; } = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    public static string DataRoot()
    {
        if (!IsElevated) return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "OrbitVirusScanner");
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "OrbitVirusScanner");
        Secure(dir);
        return dir;
    }

    static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null);
    static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    static void Secure(string dir)
    {
        var info = new DirectoryInfo(dir);
        if (info.Exists)
        {
            // %ProgramData% lets standard users create sub-folders they own. Never trust such a folder (or a link
            // planted in its place): move it aside and start clean.
            bool link = (info.Attributes & FileAttributes.ReparsePoint) != 0;
            var owner = link ? null : info.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (link || (owner != Admins && owner != System))
            {
                Directory.Move(dir, dir + ".untrusted-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss"));
                info = new DirectoryInfo(dir);
            }
        }
        const InheritanceFlags all = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        var security = new DirectorySecurity();
        security.SetOwner(Admins);
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(Admins, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(System, FileSystemRights.FullControl, all, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.ReadAndExecute, all, PropagationFlags.None, AccessControlType.Allow));
        if (info.Exists) info.SetAccessControl(security);
        else info.Create(security);
    }
}
