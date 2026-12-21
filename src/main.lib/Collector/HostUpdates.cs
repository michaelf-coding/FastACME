using System;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Collector;

/// <summary>
/// Runs updates and rollbacks for the reporter. They stop the reporter to replace its files,
/// so they run outside of its process and their outcome is collected by the reporter that
/// starts afterwards.
/// </summary>
internal interface IHostUpdates
{
    /// <summary>Start the verified command. Returns false when nothing was started.</summary>
    bool Start(string id, ManagedCommand command, SignedCommand signed);

    /// <summary>The outcome of a started command, or null while it is running.</summary>
    ManagedOutcome? Collect(string id, DateTimeOffset started);
}

/// <summary>Linux: the action service runs the command and outlives the reporter service.</summary>
internal sealed class QueuedHostUpdates(ActionSpool spool, Func<ActionRoute> route) : IHostUpdates
{
    public bool Start(string id, ManagedCommand command, SignedCommand signed)
    {
        if (route() != ActionRoute.Queued)
        {
            return false;
        }
        spool.Submit(id, signed);
        return true;
    }

    public ManagedOutcome? Collect(string id, DateTimeOffset started) => spool.Collect(id, started);
}

/// <summary>
/// Windows: a process of the same executable that the reporter service does not wait for. It
/// writes the outcome to the reporter's private folder.
/// </summary>
internal sealed class DetachedHostUpdates(string folder, TimeProvider clock) : IHostUpdates
{
    internal const string Switch = "--detached";
    private const string OutcomeFile = "update-outcome.json";

    public bool Start(string id, ManagedCommand command, SignedCommand signed)
    {
        if (ActionProcess.StartInfo(Environment.ProcessPath) is not { } options)
        {
            return false;
        }
        // Nothing may depend on a pipe to the reporter, which ends before the update does.
        options.RedirectStandardOutput = options.RedirectStandardError = false;
        options.ArgumentList.Add(Switch);
        using var process = Process.Start(options);
        if (process == null)
        {
            return false;
        }
        process.StandardInput.WriteLine(id);
        process.StandardInput.WriteLine(JsonSerializer.Serialize(ManagedActionRequest.For(command),
            ManagedActionJson.Default.ManagedActionRequest));
        process.StandardInput.Close();
        return true;
    }

    public ManagedOutcome? Collect(string id, DateTimeOffset started)
    {
        try
        {
            var path = Path.Combine(folder, OutcomeFile);
            if (File.Exists(path) && JsonSerializer.Deserialize(File.ReadAllBytes(path), ActionSpoolJson.Default.SpooledOutcome) is
                { Status: not null, Reason: not null } outcome && outcome.Id == id)
            {
                return new ManagedOutcome(outcome.Status, outcome.Reason).Checked();
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            // Read again at the next check.
        }
        return clock.GetUtcNow() - started >= ActionProcess.Timeout + TimeSpan.FromMinutes(5)
            ? new(CommandResult.Failed, "timeout") : null;
    }

    /// <summary>Side of the started process. Run one request and write its outcome.</summary>
    internal async Task<int> ServeAsync(ManagedActionHandler? handler, TextReader input)
    {
        var id = await input.ReadLineAsync();
        if (id is not { Length: > 0 and <= 64 })
        {
            return 1;
        }
        using var output = new StringWriter();
        var code = await ActionProcess.ServeAsync(handler, input, output);
        var outcome = ActionProcess.Parse(output.ToString());
        var path = Path.Combine(folder, OutcomeFile);
        var temporary = path + ".new";
        await File.WriteAllBytesAsync(temporary, JsonSerializer.SerializeToUtf8Bytes(
            new SpooledOutcome(id, outcome.Status, outcome.Reason), ActionSpoolJson.Default.SpooledOutcome));
        File.Move(temporary, path, overwrite: true);
        return code;
    }
}
