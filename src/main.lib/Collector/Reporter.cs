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
            var outcome = await TryReportAsync(candidate, token, cancellationToken);
            if (!outcome.Acknowledged)
            {
                log?.Write($"pairing failed protocol=1 reason={outcome.Reason ?? "no-acknowledgement"}");
                return false;
            }
            SaveResult(Adopt(candidate, outcome.ReportingKey), true);
            log?.Write("pairing saved protocol=1");
            return true;
        }

        private async Task<ReportOutcome> TryReportAsync(ReporterState state, string? token, CancellationToken cancellationToken,
            bool results = false) =>
            (await TrySendAsync(state, token, results, cancellationToken)).Outcome;

        private async Task<(ReportOutcome Outcome, bool CarriedResults)> TrySendAsync(ReporterState state, string? token,
            bool results, CancellationToken cancellationToken)
        {
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                var rows = snapshot();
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
                // Snapshot and network errors may contain sensitive local data.
                return (ReportOutcome.None, false);
            }
        }

        /// <summary>
        /// Sends a version 1 report with renewal results. Collectors before 1.3.0 drop a version 1
        /// report with unknown properties without an answer, so an unanswered report is sent again
        /// without the results. When that one is acknowledged, results are left out for 7 days.
        /// </summary>
        private async Task<(ReportOutcome Outcome, ReporterState State)> ReportAsync(ReporterState state,
            CancellationToken cancellationToken)
        {
            var now = clock.GetUtcNow();
            bool results = state.RenewalResultsRetryAt is not { } retry || now >= retry;
            var (outcome, carried) = await TrySendAsync(state, null, results, cancellationToken);
            if (carried && !outcome.Acknowledged && outcome.Reason == null)
            {
                var plain = await TryReportAsync(state, null, cancellationToken);
                if (plain.Acknowledged)
                {
                    log?.Write("renewal results left out for 7 days reason=not-accepted");
                    return (plain, state with { RenewalResultsRetryAt = now.AddDays(7) });
                }
                return (plain, state);
            }
            return (outcome, outcome.Acknowledged && carried ? state with { RenewalResultsRetryAt = null } : state);
        }

        private static string Describe(ReportOutcome outcome) =>
            outcome.Acknowledged ? "acknowledged" :
            outcome.Reason != null ? $"rejected reason={outcome.Reason}" : "no-acknowledgement";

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
            using var state = store.Read();
            if (state.Management is { Enabled: true } && exchange != null)
            {
                return await CheckManagedAsync(state, force, cancellationToken);
            }
            if (!force && clock.GetUtcNow() < state.NextAttempt)
            {
                return (null, state.NextAttempt);
            }
            var (outcome, reported) = await ReportAsync(state, cancellationToken);
            log?.Write($"report sent protocol=1 result={Describe(outcome)}");
            return (outcome.Acknowledged, SaveResult(Adopt(reported, outcome.ReportingKey), outcome.Acknowledged));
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
            if (state.Management!.RunningUpdate is { } running)
            {
                // The collector would take a consumed sequence without a result as a lost command.
                if (CollectUpdate(running) is not { } outcome)
                {
                    return (force ? false : null, clock.GetUtcNow() + UpdatePoll);
                }
                state = FinishUpdate(state, running, outcome);
                reportNow = true;
            }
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
                    bool acknowledged = outcome.Acknowledged;
                    log?.Write($"report sent protocol=1 fallback=true result={Describe(outcome)}");
                    now = clock.GetUtcNow();
                    state = Persist(Adopt(state, outcome.ReportingKey) with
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
                IReadOnlyList<CertificateStatus>? rows = null;
                if (reportDue)
                {
                    try
                    {
                        rows = snapshot();
                    }
                    catch (Exception) when (!cancellationToken.IsCancellationRequested)
                    {
                        // Snapshot errors may contain sensitive local data.
                        log?.Write("report failed protocol=2 reason=snapshot-unavailable");
                        // A failed recovery snapshot must advance both deadlines to avoid a busy loop.
                        if (management.FallingBack)
                        {
                            management = management with { RetryAt = now + retry };
                        }
                        state = Persist(state with { Management = management, NextAttempt = now + retry });
                        sent = false;
                        reportDue = false;
                        // Deliver completed actions even when a full snapshot cannot be built.
                        if (!pollDue && management.Results.Length == 0)
                        {
                            break;
                        }
                    }
                }

                var kind = reportDue ? ManagedRequest.Report : ManagedRequest.Poll;
                var pending = management.Results.Take(ManagementState.MaxResults).ToList();
                var request = new ManagedRequest(kind, management.LastSequence, management.Capabilities, pending, rows);
                CollectorReply? reply;
                try
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    reply = await exchange!(state.Target, state.PrivateKey, VersionService.DisplayVersion,
                        request, cancellationToken);
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested)
                {
                    reply = null;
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
                reportNow = true;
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
                        state = Persist(state with
                        {
                            Management = (management with { LastSequence = decision.Sequence })
                                .WithResult(Result(decision.Sequence, CommandResult.Rejected, decision.Reason))
                        });
                        log?.Write($"command sequence={decision.Sequence} status=rejected reason={decision.Reason}");
                        handled++;
                        break;
                    case CommandVerdict.Accepted:
                        state = decision.Command!.ChangesProgram
                            ? StartUpdate(state, decision.Command, signed)
                            : await ExecuteAsync(state, decision.Command, signed, cancellationToken);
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

        /// <summary>Start an update or a rollback. The outcome follows after the reporter has restarted.</summary>
        private ReporterState StartUpdate(ReporterState state, ManagedCommand command, SignedCommand signed)
        {
            var management = state.Management! with { LastSequence = command.Sequence };
            var now = clock.GetUtcNow();
            if (!RenewalLimits.TryStart(command, now, management.RenewalAttempts, management.ForcedRenewals,
                out var attempts, out var forced))
            {
                log?.Write($"command sequence={command.Sequence} status=rejected reason=rate-limited");
                return Persist(state with
                {
                    Management = (management with { ForcedRenewals = forced, RenewalAttempts = attempts })
                        .WithResult(Result(command.Sequence, CommandResult.Rejected, "rate-limited"))
                });
            }
            // Record the sequence before the action starts, so that it can never run twice.
            var running = new RunningUpdate(command.Sequence, command.Action, command.Version!, ActionSpool.NewId(), now);
            state = Persist(state with
            {
                Management = management with { ForcedRenewals = forced, RenewalAttempts = attempts, RunningUpdate = running }
            });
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
            return started ? state : FinishUpdate(state, running, new(CommandResult.Failed, "unavailable"));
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

        private ReporterState FinishUpdate(ReporterState state, RunningUpdate running, ManagedOutcome outcome)
        {
            log?.Write($"command sequence={running.Sequence} status={outcome.Status} reason={outcome.Reason}");
            var management = state.Management! with { RunningUpdate = null };
            if (!outcome.Started)
            {
                Dictionary<string, DateTimeOffset[]> attempts = new(management.RenewalAttempts, StringComparer.Ordinal);
                Dictionary<string, DateTimeOffset> forced = new(management.ForcedRenewals, StringComparer.Ordinal);
                RenewalLimits.Release(new(running.Sequence, running.Action, "", false, running.Version), running.StartedAt, attempts, forced);
                management = management with { RenewalAttempts = attempts, ForcedRenewals = forced };
            }
            return Persist(state with
            {
                Management = management.WithResult(Result(running.Sequence, outcome.Status, outcome.Reason))
            });
        }

        private static CommandResult Result(ulong sequence, string status, string reason) =>
            new(sequence, status, reason, ManagedOutcome.Describe(reason));

        private async Task<ReporterState> ExecuteAsync(ReporterState state, ManagedCommand command,
            SignedCommand signed, CancellationToken cancellationToken)
        {
            var management = state.Management! with { LastSequence = command.Sequence };
            var now = clock.GetUtcNow();
            // The host limits renewal attempts, whatever number of commands arrives.
            if (!RenewalLimits.TryStart(command, now, management.RenewalAttempts, management.ForcedRenewals,
                out var attempts, out var forced))
            {
                log?.Write($"command sequence={command.Sequence} status=rejected reason=rate-limited");
                return Persist(state with
                {
                    Management = (management with { ForcedRenewals = forced, RenewalAttempts = attempts })
                        .WithResult(Result(command.Sequence, CommandResult.Rejected, "rate-limited"))
                });
            }

            // Record the sequence before the action starts, so that it can never run twice.
            // The provisional result stands if this process stops before the action ends.
            state = Persist(state with
            {
                Management = (management with { ForcedRenewals = forced, RenewalAttempts = attempts })
                    .WithResult(Result(command.Sequence, CommandResult.Failed, "interrupted"))
            });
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
            log?.Write($"command sequence={command.Sequence} status={outcome.Status} reason={outcome.Reason}");
            management = state.Management!;
            if (!outcome.Started)
            {
                // Nothing ran, so the attempt does not count against the limits.
                attempts = new(management.RenewalAttempts, StringComparer.Ordinal);
                forced = new(management.ForcedRenewals, StringComparer.Ordinal);
                RenewalLimits.Release(command, now, attempts, forced);
                management = management with { RenewalAttempts = attempts, ForcedRenewals = forced };
            }
            return Persist(state with
            {
                Management = management.WithResult(Result(command.Sequence, outcome.Status, outcome.Reason))
            });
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
