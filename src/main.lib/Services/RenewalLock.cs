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
        private static readonly TimeSpan RetryInterval = TimeSpan.FromMilliseconds(500);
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
            do
            {
                try
                {
                    var options = new FileStreamOptions
                    {
                        Mode = FileMode.OpenOrCreate,
                        Access = FileAccess.ReadWrite,
                        Share = FileShare.None,
                        BufferSize = 1,
                        Options = FileOptions.None
                    };
                    if (!OperatingSystem.IsWindows())
                    {
                        options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                    }
                    return new RenewalLock(new FileStream(path, options));
                }
                catch (IOException ex) when (IsSharingViolation(ex))
                {
                    var remaining = wait - watch.Elapsed;
                    if (remaining <= TimeSpan.Zero)
                    {
                        return null;
                    }
                    waiting?.Invoke();
                    waiting = null;
                    await Task.Delay(remaining < RetryInterval ? remaining : RetryInterval, cancellationToken);
                }
            }
            while (watch.Elapsed < wait);
            return null;
        }

        /// <summary>
        /// A failed lock attempt must be visible to the user and to the scheduler.
        /// </summary>
        internal static async Task<RenewalLock?> AcquireForRun(
            ISettings settings, ILogService log, ExceptionHandler exceptionHandler, TimeSpan wait)
        {
            try
            {
                var guard = await AcquireAsync(settings.Client.ConfigurationPath, wait,
                    () => log.Warning("Another process is working on renewals, waiting for it to finish..."));
                if (guard == null)
                {
                    exceptionHandler.HandleException(message: "Another process is still working on renewals. No renewals were run. Try again later.");
                }
                return guard;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                exceptionHandler.HandleException(ex, "Renewal lock unavailable. No renewals were run");
                return null;
            }
        }

        private static bool IsSharingViolation(IOException error)
        {
            // FileStream reports ERROR_SHARING_VIOLATION as an HRESULT on Windows
            // and the native EWOULDBLOCK errno on Unix. Other I/O errors need attention.
            const int sharingViolation = unchecked((int)0x80070020);
            const int wouldBlockLinux = 11;
            const int wouldBlockBsd = 35;
            return OperatingSystem.IsWindows()
                ? error.HResult == sharingViolation
                : error.HResult == (OperatingSystem.IsLinux() ? wouldBlockLinux : wouldBlockBsd);
        }

        public void Dispose() => _stream.Dispose();
    }
}
