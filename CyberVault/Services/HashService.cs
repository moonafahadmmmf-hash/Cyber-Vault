using System.Security.Cryptography;
using System.Text;

namespace CyberVault.Services;

/// <summary>SHA-256 hashing of files and text.</summary>
public static class HashService
{
    /// <summary>Streams the file through SHA-256. FileShare flags let us read files other programs have open.</summary>
    public static string ComputeFileHash(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
        return Convert.ToHexString(SHA256.HashData(fs));
    }

    /// <summary>
    /// A file that was just modified may still be locked by the writing process,
    /// so retry a few times before giving up.
    /// </summary>
    public static string ComputeFileHashWithRetry(string path, int attempts = 6, int delayMs = 250)
    {
        for (int i = 1; ; i++)
        {
            try { return ComputeFileHash(path); }
            catch (IOException) when (i < attempts && File.Exists(path)) { Thread.Sleep(delayMs); }
        }
    }

    public static string HashText(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    public static string Short(string? hash) =>
        string.IsNullOrEmpty(hash) ? "—" : hash.Length <= 16 ? hash : $"{hash[..8]}…{hash[^8..]}";
}
