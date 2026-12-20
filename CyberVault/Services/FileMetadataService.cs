using System.Security.Principal;

namespace CyberVault.Services;

public sealed record FileMetadata(
    string Path, string Name, string Extension, long Size,
    DateTime CreatedUtc, DateTime ModifiedUtc, DateTime AccessedUtc,
    string Attributes, string? Owner, bool IsReadOnly);

/// <summary>Reads file-system metadata through the OS (timestamps, attributes, NTFS owner).</summary>
public static class FileMetadataService
{
    public static FileMetadata Read(string path)
    {
        var fi = new FileInfo(path);
        fi.Refresh();
        if (!fi.Exists) throw new FileNotFoundException("File not found.", path);
        return new FileMetadata(
            fi.FullName, fi.Name, fi.Extension, fi.Length,
            fi.CreationTimeUtc, fi.LastWriteTimeUtc, fi.LastAccessTimeUtc,
            fi.Attributes.ToString(), GetOwner(fi), fi.IsReadOnly);
    }

    /// <summary>Owner from the file's NTFS security descriptor (access-control list).</summary>
    public static string? GetOwner(FileInfo fi)
    {
        try
        {
            var sec = fi.GetAccessControl();
            return sec.GetOwner(typeof(NTAccount))?.Value;
        }
        catch (Exception) { return null; } // access denied, non-NTFS volume, unresolvable SID...
    }

    public static string FormatSize(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double v = bytes;
        int u = 0;
        while (v >= 1024 && u < units.Length - 1) { v /= 1024; u++; }
        return u == 0 ? $"{bytes} B" : $"{v:0.##} {units[u]}";
    }
}
