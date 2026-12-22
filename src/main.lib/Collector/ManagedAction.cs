using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Collector;

/// <summary>
/// Outcome of one command. Only a status and a reason code leave the process that
/// ran the action. The text sent to the collector is chosen here from a fixed list,
/// so results never carry log lines, paths, error details or secrets.
/// </summary>
internal sealed record ManagedOutcome(string Status, string Reason)
{
    private static readonly Dictionary<string, (string Status, string Text)> Reasons = new(StringComparer.Ordinal)
    {
        ["renewed"] = (CommandResult.Applied, "The certificate was renewed."),
        ["not-due"] = (CommandResult.Applied, "The renewal is not due. Nothing was changed."),
        ["persistence-failed"] = (CommandResult.Failed, "The renewal ran but its result could not be saved. Check the installed certificate and reconcile the renewal history before retrying."),
        ["renewal-unavailable"] = (CommandResult.Rejected, "The renewal has duplicate or unreadable files. Check the files and reconcile their histories on the host."),
        ["renewal-failed"] = (CommandResult.Failed, "The renewal failed. See the FastACME log on the host."),
        ["busy"] = (CommandResult.Failed, "Another renewal or update was running and did not finish in time."),
        ["timeout"] = (CommandResult.Failed, "The action did not finish in time and was stopped."),
        ["interrupted"] = (CommandResult.Failed, "The reporter stopped before the action finished. The outcome is unknown."),
        ["unavailable"] = (CommandResult.Failed, "This installation cannot run actions for the reporter."),
        ["unknown-renewal"] = (CommandResult.Rejected, "The host has no renewal with this ID."),
        ["rate-limited"] = (CommandResult.Rejected, "The limit for remote attempts was reached. Try again later."),
        ["updated"] = (CommandResult.Applied, "FastACME was updated."),
        ["restored"] = (CommandResult.Applied, "The previous version of FastACME was restored."),
        ["not-newer"] = (CommandResult.Rejected, "The host already runs this version or a newer one."),
        ["not-latest"] = (CommandResult.Rejected, "The requested version is not the latest release."),
        ["no-previous"] = (CommandResult.Rejected, "The requested version is not the one that the last update replaced."),
        ["manual-update"] = (CommandResult.Rejected, "This change needs manual steps on the host. Run wacs --update there for the reason."),
        ["update-unavailable"] = (CommandResult.Rejected, "This installation cannot update itself. Run wacs --update on the host for the reason."),
        ["download-failed"] = (CommandResult.Failed, "The release could not be downloaded and verified. Nothing was changed."),
        ["update-failed"] = (CommandResult.Failed, "The change failed and the installed version was kept. See the FastACME log on the host."),
        ["service-failed"] = (CommandResult.Failed, "The reporter service could not be restarted. Check the installed version and service on the host."),
        ["update-incomplete"] = (CommandResult.Failed, "The change failed and the installed version could not be restored. Repair FastACME on the host."),
        [CommandVerifier.Capability] = (CommandResult.Rejected, "The administrator of this host has not enabled this action."),
        [CommandVerifier.Expired] = (CommandResult.Rejected, "The command expired before the host received it."),
    };

    internal static string Describe(string reason) =>
        Reasons.TryGetValue(reason, out var entry) ? entry.Text : "No description is available.";

    /// <summary>False when the action never started, so nothing on the host changed.</summary>
    [JsonIgnore]
    internal bool Started => Reason is not ("busy" or "unavailable" or "unknown-renewal" or "renewal-unavailable"
        or "not-newer" or "not-latest" or "no-previous" or "manual-update" or "update-unavailable");

    /// <summary>Reduce an outcome from another process to a known status and reason.</summary>
    internal ManagedOutcome Checked() =>
        Reasons.TryGetValue(Reason, out var entry) && entry.Status == Status
            ? this : new(CommandResult.Failed, "interrupted");
}

/// <summary>What the action process needs to know. It never receives the signed command.</summary>
internal sealed record ManagedActionRequest(string Action, string RenewalId, bool Force, string? Version = null)
{
    internal static ManagedActionRequest For(ManagedCommand command) =>
        new(command.Action, command.RenewalId, command.Force, command.Version);
}

[JsonSerializable(typeof(ManagedActionRequest))]
[JsonSerializable(typeof(ManagedOutcome))]
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal partial class ManagedActionJson : JsonSerializerContext { }

/// <summary>Runs an action for the action process. Implemented by the host program.</summary>
internal delegate Task<ManagedOutcome> ManagedActionHandler(ManagedActionRequest request);

/// <summary>
/// Remote actions run in a separate, short-lived process of the same executable. The
/// reporter process, which parses network input, never loads renewal plugins or their
/// credentials. The request travels over standard input and is used only as a key to
/// look up a local renewal: it is never a path, a program, an argument or a credential.
/// </summary>
internal static class ActionProcess
{
    internal const string Command = "act";
    internal static readonly TimeSpan Timeout = TimeSpan.FromMinutes(45);

    /// <summary>
    /// How the action process is started. Nothing from a command is part of it: the
    /// program is this executable and the arguments are constant.
    /// </summary>
    internal static ProcessStartInfo? StartInfo(string? path)
    {
        if (path == null || !Path.IsPathFullyQualified(path) ||
            !Path.GetFileNameWithoutExtension(path).Equals("wacs", StringComparison.OrdinalIgnoreCase))
        {
            // Only the standalone executable can start itself again.
            return null;
        }
        var options = new ProcessStartInfo(path)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = AppContext.BaseDirectory
        };
        options.ArgumentList.Add("--collector");
        options.ArgumentList.Add(Command);
        return options;
    }

    /// <summary>Reporter side. Start the action process and wait for its outcome.</summary>
    internal static async Task<ManagedOutcome> RunAsync(ManagedCommand command, SignedCommand signed,
        CancellationToken cancellationToken)
    {
        var options = StartInfo(Environment.ProcessPath);
        if (options == null)
        {
            return new(CommandResult.Failed, "unavailable");
        }
        using var process = Process.Start(options);
        if (process == null)
        {
            return new(CommandResult.Failed, "unavailable");
        }
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(Timeout);
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var error = process.StandardError.ReadToEndAsync(limit.Token);
            await process.StandardInput.WriteLineAsync(JsonSerializer.Serialize(
                ManagedActionRequest.For(command),
                ManagedActionJson.Default.ManagedActionRequest));
            process.StandardInput.Close();
            await process.WaitForExitAsync(limit.Token);
            await error;
            return Parse(await output);
        }
        catch (Exception e) when (e is OperationCanceledException or IOException)
        {
            try { process.Kill(entireProcessTree: true); }
            catch (Exception k) when (k is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            cancellationToken.ThrowIfCancellationRequested();
            return new(CommandResult.Failed, e is OperationCanceledException ? "timeout" : "interrupted");
        }
    }

    // The outcome is the last line of standard output.
    internal static ManagedOutcome Parse(string output)
    {
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        try
        {
            if (lines.Length > 0 && lines[^1].Length <= 256 &&
                JsonSerializer.Deserialize(lines[^1], ManagedActionJson.Default.ManagedOutcome) is
                    { Status: not null, Reason: not null } outcome)
            {
                return outcome.Checked();
            }
        }
        catch (JsonException) { }
        return new(CommandResult.Failed, "interrupted");
    }

    /// <summary>Action process side. Read one request, run it and print the outcome.</summary>
    internal static async Task<int> ServeAsync(ManagedActionHandler? handler, TextReader input, TextWriter output)
    {
        ManagedOutcome outcome;
        try
        {
            var line = await input.ReadLineAsync();
            var request = line is { Length: > 0 and <= 1024 }
                ? JsonSerializer.Deserialize(line, ManagedActionJson.Default.ManagedActionRequest) : null;
            outcome = handler == null || request is not ({ Action: ManagementState.Renew, RenewalId.Length: > 0 }
                or { Action: ManagementState.Update or ManagementState.Rollback, Version.Length: > 0 })
                ? new(CommandResult.Failed, "unavailable")
                : (await handler(request)).Checked();
        }
        catch (Exception)
        {
            // Errors from the renewal code may contain sensitive local data.
            outcome = new(CommandResult.Failed, "renewal-failed");
        }
        await output.WriteLineAsync(JsonSerializer.Serialize(outcome, ManagedActionJson.Default.ManagedOutcome));
        await output.FlushAsync();
        return outcome.Status == CommandResult.Failed ? 1 : 0;
    }
}
