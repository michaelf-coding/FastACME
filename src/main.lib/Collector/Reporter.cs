using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Collector
{
    internal delegate Task<bool> SendReport(CollectorTarget target, byte[] key, string? token,
        string version, IReadOnlyList<CertificateStatus> snapshot, CancellationToken cancellationToken);

    internal sealed class Reporter(ReporterStore store, Func<IReadOnlyList<CertificateStatus>> snapshot,
        SendReport send, TimeProvider clock)
    {
        internal async Task<bool> EnrollAsync(CollectorTarget target, string token, CancellationToken cancellationToken)
        {
            using var lease = store.Acquire();
            using var candidate = new ReporterState(target, CollectorTransport.GenerateKey(), default, default);
            if (!await TryReportAsync(candidate, token, cancellationToken))
            {
                return false;
            }
            SaveResult(candidate, true);
            return true;
        }

        private async Task<bool> TryReportAsync(ReporterState state, string? token, CancellationToken cancellationToken)
        {
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                return await send(state.Target, state.PrivateKey, token, VersionService.DisplayVersion,
                    snapshot(), cancellationToken);
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // Snapshot and network errors may contain sensitive local data.
                return false;
            }
        }

        private DateTimeOffset SaveResult(ReporterState state, bool success)
        {
            var now = clock.GetUtcNow();
            var next = now.AddHours(success ? 24 : 1);
            store.Save(state with { LastSuccess = success ? now : state.LastSuccess, NextAttempt = next });
            return next;
        }

        internal async Task<(bool? Sent, DateTimeOffset Next)> CheckAsync(bool force, CancellationToken cancellationToken)
        {
            using var lease = store.Acquire();
            using var state = store.Read();
            if (!force && clock.GetUtcNow() < state.NextAttempt)
            {
                return (null, state.NextAttempt);
            }
            var sent = await TryReportAsync(state, null, cancellationToken);
            return (sent, SaveResult(state, sent));
        }

        internal async Task RunAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                TimeSpan delay;
                try
                {
                    var result = await CheckAsync(false, cancellationToken);
                    delay = result.Next - clock.GetUtcNow();
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested)
                {
                    Console.Error.WriteLine("Reporter state unavailable. Retrying in one minute.");
                    delay = TimeSpan.FromMinutes(1);
                }
                // Periodically account for clock changes and manual reports.
                await Task.Delay(TimeSpan.FromSeconds(Math.Clamp(delay.TotalSeconds, 1, 3600)),
                    clock, cancellationToken);
            }
        }
    }
}
