using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Collector
{
    internal delegate Task<ReportOutcome> SendReport(CollectorTarget target, byte[] key, string? token,
        string version, IReadOnlyList<CertificateStatus> snapshot, CancellationToken cancellationToken);

    internal delegate Task<CollectorReply?> ExchangeReport(CollectorTarget target, byte[] key,
        string version, ManagedRequest request, CancellationToken cancellationToken);

    /// <summary>Runs one verified command through the local renewal code and returns its outcome.</summary>
    internal delegate Task<ManagedOutcome> RunAction(ManagedCommand command, SignedCommand signed,
        CancellationToken cancellationToken);

    internal sealed class Reporter(ReporterStore store, Func<IReadOnlyList<CertificateStatus>> snapshot,
        SendReport send, TimeProvider clock, ExchangeReport? exchange = null, RunAction? run = null,
        ReporterLog? log = null, IHostUpdates? updates = null)
    {
        private static readonly TimeSpan UpdatePoll = TimeSpan.FromSeconds(5);

        // A report, the commands in its reply and the report that carries their results.
        private const int MaxRounds = 4;

        internal async Task<bool> EnrollAsync(CollectorTarget target, string token, CancellationToken cancellationToken)
        {
            using var lease = store.Acquire();
            // A new pairing starts without remote management. The opt-in belongs to one collector.
            using var candidate = new ReporterState(target, CollectorTransport.GenerateKey(), default, default);
            var (outcome, _) = await TrySendAsync(candidate, token, false, cancellationToken);
            if (outcome?.Acknowledged != true)
            {
                var reason = outcome == null ? "snapshot-unavailable" : outcome.Reason ?? "no-acknowledgement";
                log?.Write($"pairing failed protocol=1 reason={reason}");
                return false;
            }
            SaveResult(Adopt(candidate, outcome.ReportingKey), true);
            log?.Write("pairing saved protocol=1");
            return true;
        }

        private IReadOnlyList<CertificateStatus>? TrySnapshot(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                return snapshot();
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // Snapshot errors may contain sensitive local data.
                return null;
            }
        }

        // A null outcome means the local snapshot failed before we could send.
        private async Task<(ReportOutcome? Outcome, bool CarriedResults)> TrySendAsync(ReporterState state, string? token,
            bool results, CancellationToken cancellationToken)
        {
            var rows = TrySnapshot(cancellationToken);
            if (rows == null)
            {
                return (null, false);
            }
            try
            {
                bool carried = results && rows.Any(r => r.LastRenewal != null);
                if (!carried)
                {
                    rows = [.. rows.Select(r => r.LastRenewal == null ? r : r with { LastRenewal = null })];
                }
                return (await send(state.Target, state.PrivateKey, token, VersionService.DisplayVersion,
                    rows, cancellationToken), carried);
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // Network errors may contain sensitive local data.
                return (ReportOutcome.None, false);
            }
        }

        /// <summary>
        /// Sends a version 1 report with renewal results. Collectors before 1.3.0 drop a version 1
        /// report with unknown properties without an answer, so an unanswered report is sent again
        /// without the results. When that one is acknowledged, results are left out for 7 days.
        /// </summary>
        private async Task<(ReportOutcome? Outcome, ReporterState State)> ReportAsync(ReporterState state,
            CancellationToken cancellationToken)
        {
            var now = clock.GetUtcNow();
            bool results = state.RenewalResultsRetryAt is not { } retry || now >= retry;
            var (outcome, carried) = await TrySendAsync(state, null, results, cancellationToken);
            if (carried && outcome is { Acknowledged: false, Reason: null })
            {
                var (plain, _) = await TrySendAsync(state, null, false, cancellationToken);
                if (plain?.Acknowledged == true)
                {
                    log?.Write("renewal results left out for 7 days reason=not-accepted");
                    return (plain, state with { RenewalResultsRetryAt = now.AddDays(7) });
                }
                return (plain, state);
            }
            return (outcome, outcome?.Acknowledged == true && carried ? state with { RenewalResultsRetryAt = null } : state);
        }

        private void LogReport(ReportOutcome? outcome, bool fallback = false)
        {
            var protocol = fallback ? "protocol=1 fallback=true" : "protocol=1";
            if (outcome == null)
            {
                log?.Write($"report failed {protocol} reason=snapshot-unavailable");
                return;
            }
            var result = outcome.Acknowledged ? "acknowledged" :
                outcome.Reason != null ? $"rejected reason={outcome.Reason}" : "no-acknowledgement";
            log?.Write($"report sent {protocol} result={result}");
        }

        /// <summary>
        /// Pin the reporting key that the collector announced in an authenticated answer.
        /// The collector announces it after a key rotation, while it still accepts the previous key.
        /// </summary>
        private ReporterState Adopt(ReporterState state, string? reportingKey)
        {
            if (reportingKey == null || reportingKey == state.Target.Pin)
            {
                return state;
            }
            if (!CollectorTransport.IsValidPin(reportingKey))
            {
                log?.Write("reporting key ignored reason=invalid");
                return state;
            }
            log?.Write($"reporting key updated sha256={ManagementKey.Fingerprint(reportingKey)}");
            return state with { Target = state.Target with { Pin = reportingKey } };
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
            using var saved = store.Read();
            var state = saved;
            // Revoking consent stops new commands. A started update still owns its sequence
            // and must have a result before any managed request can acknowledge that sequence.
            if (state.Management?.RunningUpdate is { } running)
            {
                if (CollectUpdate(running) is not { } completed)
                {
                    return (force ? false : null, clock.GetUtcNow() + UpdatePoll);
                }
                var command = new ManagedCommand(running.Sequence, running.Action, "", false, running.Version);
                state = FinishAction(state, command, running.StartedAt, completed);
            }
            if (state.Management is { Enabled: true } && exchange != null)
            {
                return await CheckManagedAsync(state, force, cancellationToken);
            }
            if (!force && clock.GetUtcNow() < state.NextAttempt)
            {
                return (null, state.NextAttempt);
            }
            var (outcome, reported) = await ReportAsync(state, cancellationToken);
            LogReport(outcome);
            bool acknowledged = outcome?.Acknowledged == true;
            return (acknowledged, SaveResult(Adopt(reported, outcome?.ReportingKey), acknowledged));
        }

        private ReporterState Persist(ReporterState state)
        {
            store.Save(state);
            return state;
        }

        private static DateTimeOffset NextWake(ReporterState state)
        {
            if (state.Management is not { Enabled: true } management)
            {
                return state.NextAttempt;
            }
            var next = management.FallingBack ? management.RetryAt :
                management.Capabilities.Length > 0 ? management.NextPoll : state.NextAttempt;
            return next < state.NextAttempt ? next : state.NextAttempt;
        }

        private async Task<(CollectorReply? Reply, string? LocalFailure)> TryExchangeAsync(ReporterState state,
            string kind, IReadOnlyList<CommandResult> pending, CancellationToken cancellationToken)
        {
            var management = state.Management!;
            IReadOnlyList<CertificateStatus>? rows = null;
            if (kind == ManagedRequest.Report)
            {
                rows = TrySnapshot(cancellationToken);
                if (rows == null)
                {
                    return (null, "snapshot-unavailable");
                }
            }
            var request = new ManagedRequest(kind, management.LastSequence, management.Capabilities, pending, rows);
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                return (await exchange!(state.Target, state.PrivateKey, VersionService.DisplayVersion,
                    request, cancellationToken), null);
            }
            catch (ReportTooLargeException) when (kind == ManagedRequest.Report && !cancellationToken.IsCancellationRequested)
            {
                return (null, "report-too-large");
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                return (null, null);
            }
        }

        /// <summary>
        /// Version 2 schedule: a full report every 24 hours and after each handled command,
        /// a poll at the configured interval in between. After three exchanges without a
        /// reply the reporter sends version 1 reports and tries version 2 again once a day.
        /// </summary>
        private async Task<(bool? Sent, DateTimeOffset Next)> CheckManagedAsync(ReporterState state, bool force,
            CancellationToken cancellationToken)
        {
            bool? sent = null;
            bool reportNow = force;
            for (int round = 0; round < MaxRounds; round++)
            {
                var management = state.Management!;
                var now = clock.GetUtcNow();
                bool reportDue = reportNow || now >= state.NextAttempt ||
                    (management.FallingBack && now >= management.RetryAt);
                bool pollDue = !management.FallingBack && management.Capabilities.Length > 0 && now >= management.NextPoll;
                if (!reportDue && !pollDue)
                {
                    break;
                }
                reportNow = false;

                if (management.FallingBack && now < management.RetryAt)
                {
                    (var outcome, state) = await ReportAsync(state, cancellationToken);
                    bool acknowledged = outcome?.Acknowledged == true;
                    LogReport(outcome, fallback: true);
                    now = clock.GetUtcNow();
                    state = Persist(Adopt(state, outcome?.ReportingKey) with
                    {
                        LastSuccess = acknowledged ? now : state.LastSuccess,
                        NextAttempt = now.AddHours(acknowledged ? 24 : 1)
                    });
                    sent ??= acknowledged;
                    break;
                }

                // A failed report is retried at the next poll, or after one hour without polling.
                var retry = management.Capabilities.Length > 0 && management.PollInterval < TimeSpan.FromHours(1)
                    ? management.PollInterval : TimeSpan.FromHours(1);
                var kind = reportDue ? ManagedRequest.Report : ManagedRequest.Poll;
                var pending = management.Results.Take(ManagementState.MaxResults).ToList();
                var (reply, localFailure) = await TryExchangeAsync(state, kind, pending, cancellationToken);
                if (localFailure != null)
                {
                    log?.Write($"report failed protocol=2 reason={localFailure}");
                    now = clock.GetUtcNow();
                    // Advance both deadlines when a recovery report cannot be built.
                    if (management.FallingBack)
                    {
                        management = management with { RetryAt = now + retry };
                    }
                    state = Persist(state with { Management = management, NextAttempt = now + retry });
                    sent = false;
                    // A local failure is not a silent exchange. Keep polling and delivering
                    // results, even on the first version 2 attempt after fallback.
                    if (!pollDue && pending.Count == 0 && !(management.FallingBack && management.Capabilities.Length > 0))
                    {
                        break;
                    }
                    reportDue = false;
                    kind = ManagedRequest.Poll;
                    (reply, _) = await TryExchangeAsync(state, kind, pending, cancellationToken);
                }
                now = clock.GetUtcNow();
                log?.Write($"{kind} sent protocol=2 results={pending.Count} " +
                    (reply == null ? "reply=none" : reply.Rejected ? $"reply=rejected reason={reply.Reason}" : "reply=ok") +
                    (reply is { Commands.Count: > 0 } ? $" commands={reply.Commands.Count}" : ""));

                if (reply is { Rejected: true })
                {
                    // The collector answered, so version 2 works. It confirmed nothing, so
                    // results stay pending and a refused report is retried as after no reply.
                    state = Persist(state with
                    {
                        Management = management with { SilentExchanges = 0, NextPoll = now + management.PollInterval },
                        NextAttempt = reportDue ? now + retry : state.NextAttempt
                    });
                    if (reportDue)
                    {
                        sent = false;
                    }
                    break;
                }

                if (reply == null)
                {
                    management = management with
                    {
                        SilentExchanges = Math.Min(management.SilentExchanges + 1, ManagementState.FallbackAfter),
                        NextPoll = now + management.PollInterval
                    };
                    if (management.FallingBack)
                    {
                        // Keep a daily recovery deadline independent of the version 1 reporting schedule.
                        log?.Write("no version 2 reply, sending version 1 reports");
                        state = Persist(state with { Management = management with { RetryAt = now.AddHours(24) } });
                        if (reportDue)
                        {
                            reportNow = true;
                            continue;
                        }
                        break;
                    }
                    state = Persist(state with
                    {
                        Management = management,
                        NextAttempt = reportDue ? now + retry : state.NextAttempt
                    });
                    if (reportDue)
                    {
                        sent = false;
                    }
                    break;
                }

                // A reply confirms the request, including the results that it carried.
                var delivered = pending.Select(r => r.Sequence).ToHashSet();
                state = Adopt(state, reply.ReportingKey) with
                {
                    Management = management with
                    {
                        SilentExchanges = 0,
                        NextPoll = now + management.PollInterval,
                        Results = [.. management.Results.Where(r => !delivered.Contains(r.Sequence))]
                    }
                };
                if (reportDue)
                {
                    state = state with { LastSuccess = now, NextAttempt = now.AddHours(24) };
                    sent ??= true;
                }
                state = Persist(state);

                int handled;
                (state, handled) = await HandleCommandsAsync(state, reply.Commands, cancellationToken);
                if (state.Management!.RunningUpdate != null)
                {
                    return (sent, clock.GetUtcNow() + UpdatePoll);
                }
                if (handled == 0)
                {
                    break;
                }
            }
            return (state.Management!.Results.Length > 0 && sent == true ? false : sent, NextWake(state));
        }

        /// <summary>
        /// Check and handle the commands of one reply in ascending sequence order.
        /// Returns the number of commands that produced a result.
        /// </summary>
        private async Task<(ReporterState State, int Handled)> HandleCommandsAsync(ReporterState state,
            IReadOnlyList<SignedCommand> commands, CancellationToken cancellationToken)
        {
            var ordered = new List<(ulong Sequence, SignedCommand Command)>();
            foreach (var command in commands)
            {
                var first = CommandVerifier.Verify(command, state.Management, state.Target.ClientId, clock.GetUtcNow());
                if (first.Verdict == CommandVerdict.Ignored)
                {
                    log?.Write($"command discarded reason={first.Reason}");
                    continue;
                }
                ordered.Add((first.Sequence, command));
            }

            int handled = 0;
            foreach (var (_, signed) in ordered.OrderBy(c => c.Sequence))
            {
                // Check again: an earlier command of this reply has advanced the sequence and the clock.
                var management = state.Management!;
                var decision = CommandVerifier.Verify(signed, management, state.Target.ClientId, clock.GetUtcNow());
                switch (decision.Verdict)
                {
                    case CommandVerdict.Ignored:
                        log?.Write($"command discarded reason={decision.Reason}");
                        break;
                    case CommandVerdict.Rejected:
                        state = PersistResult(state, management with { LastSequence = decision.Sequence },
                            decision.Sequence, CommandResult.Rejected, decision.Reason);
                        log?.Write($"command sequence={decision.Sequence} status=rejected reason={decision.Reason}");
                        handled++;
                        break;
                    case CommandVerdict.Accepted:
                        state = await ExecuteAsync(state, decision.Command!, signed, cancellationToken);
                        handled++;
                        break;
                }
                if (state.Management!.RunningUpdate != null)
                {
                    // The collector sends later commands again after the update.
                    break;
                }
            }
            return (state, handled);
        }

        // Save the refresh deadline with the result so that a restart or the round limit
        // cannot leave the new inventory waiting for tomorrow's report.
        private ReporterState PersistResult(ReporterState state, ManagementState management,
            ulong sequence, string status, string reason) => Persist(state with
        {
            Management = management.WithResult(new(sequence, status, reason, ManagedOutcome.Describe(reason))),
            NextAttempt = clock.GetUtcNow()
        });

        /// <summary>Start an update or a rollback. The outcome follows after the reporter has restarted.</summary>
        private ReporterState StartUpdate(ReporterState state, ManagementState management, ManagedCommand command,
            SignedCommand signed, DateTimeOffset now)
        {
            var running = new RunningUpdate(command.Sequence, command.Action, command.Version!, ActionSpool.NewId(), now);
            state = Persist(state with { Management = management with { RunningUpdate = running } });
            log?.Write($"command sequence={command.Sequence} action={command.Action} version={command.Version} started");
            bool started = false;
            try
            {
                started = updates?.Start(running.Id, command, signed) == true;
            }
            catch (Exception)
            {
                // The action service or the program is not available.
            }
            return started ? state : FinishAction(state, command, now, new(CommandResult.Failed, "unavailable"));
        }

        private ManagedOutcome? CollectUpdate(RunningUpdate running)
        {
            try
            {
                return updates == null ? new(CommandResult.Failed, "interrupted") : updates.Collect(running.Id, running.StartedAt);
            }
            catch (Exception e) when (e is System.IO.IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }

        private ReporterState FinishAction(ReporterState state, ManagedCommand command, DateTimeOffset started,
            ManagedOutcome outcome)
        {
            log?.Write($"command sequence={command.Sequence} status={outcome.Status} reason={outcome.Reason}");
            var management = state.Management! with { RunningUpdate = null };
            if (!outcome.Started)
            {
                // Nothing ran, so the attempt does not count against the limits.
                Dictionary<string, DateTimeOffset[]> attempts = new(management.RenewalAttempts, StringComparer.Ordinal);
                Dictionary<string, DateTimeOffset> forced = new(management.ForcedRenewals, StringComparer.Ordinal);
                RenewalLimits.Release(command, started, attempts, forced);
                management = management with { RenewalAttempts = attempts, ForcedRenewals = forced };
            }
            return PersistResult(state, management, command.Sequence, outcome.Status, outcome.Reason);
        }

        private async Task<ReporterState> ExecuteAsync(ReporterState state, ManagedCommand command,
            SignedCommand signed, CancellationToken cancellationToken)
        {
            var management = state.Management!;
            var now = clock.GetUtcNow();
            bool allowed = RenewalLimits.TryStart(command, now, management.RenewalAttempts, management.ForcedRenewals,
                out var attempts, out var forced);
            management = management with
            {
                LastSequence = command.Sequence, ForcedRenewals = forced, RenewalAttempts = attempts
            };
            if (!allowed)
            {
                log?.Write($"command sequence={command.Sequence} status=rejected reason=rate-limited");
                return PersistResult(state, management, command.Sequence, CommandResult.Rejected, "rate-limited");
            }

            // Save the sequence and attempt once, with the update ID or a provisional
            // renewal result that stands if this process stops before the action ends.
            if (command.ChangesProgram)
            {
                return StartUpdate(state, management, command, signed, now);
            }
            state = PersistResult(state, management, command.Sequence, CommandResult.Failed, "interrupted");
            log?.Write($"command sequence={command.Sequence} action={command.Action} " +
                $"renewal={ReporterLog.Clean(command.RenewalId)} force={command.Force} started");

            ManagedOutcome outcome;
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                outcome = run == null
                    ? new(CommandResult.Failed, "unavailable")
                    : (await run(command, signed, cancellationToken)).Checked();
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // Errors from the renewal code may contain sensitive local data.
                outcome = new(CommandResult.Failed, "renewal-failed");
            }
            return FinishAction(state, command, now, outcome);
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
                // Periodically account for clock changes, manual reports and a changed opt-in.
                await Task.Delay(TimeSpan.FromSeconds(Math.Clamp(delay.TotalSeconds, 1, 300)),
                    clock, cancellationToken);
            }
        }
    }
}
