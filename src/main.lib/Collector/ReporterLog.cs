using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

namespace PKISharp.WACS.Collector;

/// <summary>
/// Append-only log of reports, replies, commands and failures, kept beside the
/// reporter state. Lines never contain keys, report contents or error details
/// from renewals. Logging is best effort and never fails a report.
/// </summary>
internal sealed class ReporterLog(string root, TimeProvider clock, bool echo = false)
{
    internal const string FileName = "reporter.log";
    private const long MaxBytes = 1_048_576;
    private readonly object _gate = new();

    internal string Path { get; } = System.IO.Path.Combine(root, FileName);

    internal void Write(string message)
    {
        var line = $"{clock.GetUtcNow().UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)} {message}";
        lock (_gate)
        {
            try
            {
                if (echo) Console.Error.WriteLine(line);
                if (!Directory.Exists(root)) return;
                var file = new FileInfo(Path);
                if (file.Exists && file.Attributes.HasFlag(FileAttributes.ReparsePoint)) return;
                if (file.Exists && file.Length > MaxBytes)
                    File.Move(Path, Path + ".1", overwrite: true);
                var options = new FileStreamOptions { Access = FileAccess.Write, Mode = FileMode.Append, Share = FileShare.Read };
                if (!OperatingSystem.IsWindows())
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                using var output = new FileStream(Path, options);
                output.Write(Encoding.UTF8.GetBytes(line + "\n"));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }

    /// <summary>Make a value from the network safe for one log line.</summary>
    internal static string Clean(string? value, int limit = 64)
    {
        if (string.IsNullOrEmpty(value)) return "-";
        var text = new string([.. value.Take(limit).Select(c =>
            char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or ':' ? c : '?')]);
        return value.Length > limit ? text + "..." : text;
    }
}
