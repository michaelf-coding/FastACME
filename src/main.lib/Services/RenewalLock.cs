using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    /// <summary>
    /// Lock shared by every process that works on the renewals of one configuration
    /// directory: the scheduled renewal run, a run from the renewal manager and a
    /// renewal requested through the collector. The operating system releases the
    /// lock when its holder exits, so a stopped process cannot leave it behind.
    /// </summary>
    internal sealed class RenewalLock : IDisposable
    {
        internal const string FileName = "renewals.lock";
        private readonly FileStream _stream;

        private RenewalLock(FileStream stream) => _stream = stream;

        /// <summary>
        /// Wait for the lock. Returns null when it stays held for longer than
        /// <paramref name="wait"/>. Throws when the lock file cannot be used at all.
        /// </summary>
        internal static async Task<RenewalLock?> AcquireAsync(string directory, TimeSpan wait,
            Action? waiting = null, CancellationToken cancellationToken = default)
        {
            var path = Path.Combine(directory, FileName);
            var watch = Stopwatch.StartNew();
            while (true)
            {
                try
                {
                    return new RenewalLock(new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite,
                        FileShare.None, 1, FileOptions.None));
                }
                catch (IOException ex) when (ex is not (FileNotFoundException or DirectoryNotFoundException
                    or PathTooLongException or DriveNotFoundException))
                {
                    // Held by another process.
                    if (watch.Elapsed >= wait)
                    {
                        return null;
                    }
                    waiting?.Invoke();
                    waiting = null;
                    await Task.Delay(500, cancellationToken);
                }
            }
        }

        public void Dispose() => _stream.Dispose();
    }
}
