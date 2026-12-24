using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Collector;

/// <summary>The local opt-in as the action service reads it: the pinned key, the allowed actions and the client.</summary>
internal sealed record ActionPin(string Key, string[] Capabilities, string ClientId);

/// <summary>A signed command handed from the reporter to the action service, unchanged.</summary>
internal sealed record SpooledCommand(string Id, string Payload, string Signature);

/// <summary>The outcome of one spooled command.</summary>
internal sealed record SpooledOutcome(string Id, string Status, string Reason);

/// <summary>Sequence and attempt history of the action service.</summary>
internal sealed record ActionState
{
    public string? SequenceKey { get; init; }
    public string? SequenceClientId { get; init; }
    public ulong LastSequence { get; init; }
    public Dictionary<string, DateTimeOffset> ForcedRenewals { get; init; } = [];
    public Dictionary<string, DateTimeOffset[]> RenewalAttempts { get; init; } = [];
}

[JsonSerializable(typeof(ActionPin))]
[JsonSerializable(typeof(SpooledCommand))]
[JsonSerializable(typeof(SpooledOutcome))]
[JsonSerializable(typeof(ActionState))]
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal partial class ActionSpoolJson : JsonSerializerContext { }

/// <summary>
/// On Linux, remote renewals run in a separate system service. The reporter service keeps
/// its restrictions and only places the signed command in a spool folder. A path unit
/// starts the action service, which verifies the command again against the opt-in that
/// <c>manage</c> saved outside the reporter's writable folders, applies its own sequence
/// and attempt limits, runs the renewal and writes the outcome to its own folder.
/// </summary>
internal sealed class ActionSpool(string spool, string pinPath, string stateFolder, TimeProvider clock,
    Func<string, bool> trustedOwner)
{
    internal const string PinFolder = "/etc/fastacme-reporter";
    internal const string MachineSpool = "/var/lib/fastacme-reporter/spool";
    internal const string MachineState = "/var/lib/fastacme-action";
    internal const string CommandFile = "command.json";
    private const string ActiveFile = "command.active", ExpiredFile = "command.expired", OutcomeFile = "outcome.json";
    private const int MaxCommandBytes = 65_536, MaxSmallFileBytes = 1_048_576;
    private const UnixFileMode FileMode600 = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode DirectoryMode700 = FileMode600 | UnixFileMode.UserExecute;

    internal static string MachinePin => Path.Combine(PinFolder, "management.json");

    internal static ActionSpool Machine => new(MachineSpool, MachinePin, MachineState, TimeProvider.System,
        ReporterService.IsRootOwned);

    /// <summary>The time the action service has to take a command from the spool.</summary>
    internal TimeSpan ClaimTimeout { get; init; } = TimeSpan.FromMinutes(2);
    /// <summary>The time the reporter waits for an outcome. The action service unit stops a renewal after 45 minutes.</summary>
    internal TimeSpan OutcomeTimeout { get; init; } = ActionProcess.Timeout + TimeSpan.FromMinutes(5);
    internal TimeSpan PollDelay { get; init; } = TimeSpan.FromSeconds(2);

    internal string PendingPath => Path.Combine(spool, CommandFile);

    internal static string NewId() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));

    /// <summary>Reporter side. Spool the signed command and wait for the outcome.</summary>
    internal async Task<ManagedOutcome> RunAsync(ManagedCommand command, SignedCommand signed,
        CancellationToken cancellationToken)
    {
        var id = NewId();
        Submit(id, signed);
        var started = clock.GetUtcNow();
        while (true)
        {
            await Task.Delay(PollDelay, cancellationToken);
            if (Collect(id, started) is { } outcome)
            {
                return outcome;
            }
        }
    }

    /// <summary>Reporter side. Place the signed command in the spool under a new ID.</summary>
    internal void Submit(string id, SignedCommand signed)
    {
        CreatePrivateFolder(spool);
        var temporary = PendingPath + ".new";
        File.Delete(temporary);
        WritePrivate(temporary, JsonSerializer.SerializeToUtf8Bytes(
            new SpooledCommand(id, Base64Url.EncodeToString(signed.Payload), Base64Url.EncodeToString(signed.Signature)),
            ActionSpoolJson.Default.SpooledCommand));
        File.Move(temporary, PendingPath, overwrite: true);
    }

    /// <summary>Reporter side. The outcome of a submitted command, or null while it is running.</summary>
    internal ManagedOutcome? Collect(string id, DateTimeOffset started)
    {
        if (ReadOutcome(id) is { } outcome)
        {
            return new ManagedOutcome(outcome.Status, outcome.Reason).Checked();
        }
        var waited = clock.GetUtcNow() - started;
        if (waited >= ClaimTimeout && File.Exists(PendingPath))
        {
            try
            {
                // Still in the spool: the action service did not start. Nothing ran.
                var expired = Path.Combine(spool, ExpiredFile);
                File.Move(PendingPath, expired, overwrite: true);
                File.Delete(expired);
                return new(CommandResult.Failed, "unavailable");
            }
            catch (FileNotFoundException)
            {
                // Taken by the action service in the meantime.
            }
        }
        return waited >= OutcomeTimeout ? new(CommandResult.Failed, "timeout") : null;
    }

    private SpooledOutcome? ReadOutcome(string id)
    {
        try
        {
            var bytes = ReadSmall(Path.Combine(stateFolder, OutcomeFile), MaxSmallFileBytes);
            var outcome = bytes == null ? null : JsonSerializer.Deserialize(bytes, ActionSpoolJson.Default.SpooledOutcome);
            return outcome is { Status: not null, Reason: not null } && outcome.Id == id ? outcome : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Action service side. Take the spooled command, verify it again and run it. Returns
    /// 0 when the spool held no command.
    /// </summary>
    internal async Task<int> ServeAsync(ManagedActionHandler? handler, TextWriter log)
    {
        if (!TrustedFolder(spool))
        {
            log.WriteLine("action spool folder not trusted");
            return 1;
        }
        var active = Path.Combine(spool, ActiveFile);
        try
        {
            File.Move(PendingPath, active, overwrite: true);
        }
        catch (FileNotFoundException)
        {
            return 0;
        }
        SpooledCommand? spooled = null;
        try
        {
            // The spool belongs to the reporter. Read only a regular file and never write there.
            var bytes = new FileInfo(active).LinkTarget == null ? ReadSmall(active, MaxCommandBytes) : null;
            spooled = bytes == null ? null : JsonSerializer.Deserialize(bytes, ActionSpoolJson.Default.SpooledCommand);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { }
        finally
        {
            File.Delete(active);
        }
        if (spooled is not { Id.Length: > 0 and <= 64, Payload: not null, Signature: not null } ||
            !Base64Url.IsValid(spooled.Payload) || !Base64Url.IsValid(spooled.Signature))
        {
            log.WriteLine("action command discarded reason=format");
            return 1;
        }
        ManagedOutcome outcome;
        try
        {
            outcome = await DecideAsync(new SignedCommand(Base64Url.DecodeFromChars(spooled.Payload),
                Base64Url.DecodeFromChars(spooled.Signature)), handler, log);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
        {
            // The opt-in or the history could not be read or saved. Nothing ran.
            log.WriteLine("action state unavailable");
            outcome = new(CommandResult.Failed, "unavailable");
        }
        CreatePrivateFolder(stateFolder);
        WriteAtomic(Path.Combine(stateFolder, OutcomeFile), JsonSerializer.SerializeToUtf8Bytes(
            new SpooledOutcome(spooled.Id, outcome.Status, outcome.Reason), ActionSpoolJson.Default.SpooledOutcome));
        return outcome.Status == CommandResult.Failed ? 1 : 0;
    }

    private async Task<ManagedOutcome> DecideAsync(SignedCommand signed, ManagedActionHandler? handler, TextWriter log)
    {
        CreatePrivateFolder(stateFolder);
        var statePath = Path.Combine(stateFolder, "state.json");
        using var lease = LockState(statePath);
        var pin = ReadPin();
        var state = ReadState(statePath);
        ManagementState? management = null;
        if (pin != null)
        {
            var fingerprint = ManagementKey.Fingerprint(pin.Key);
            // Legacy history without a known client keeps its sequence for the same key.
            // A new pairing resets only the sequence. Attempt limits apply to the host.
            var samePairing = state.SequenceKey == fingerprint &&
                (state.SequenceClientId == null || state.SequenceClientId == pin.ClientId);
            state = state with
            {
                SequenceKey = fingerprint,
                SequenceClientId = pin.ClientId,
                LastSequence = samePairing ? state.LastSequence : 0
            };
            management = new ManagementState
            {
                Key = pin.Key,
                Capabilities = pin.Capabilities,
                SequenceKey = fingerprint,
                LastSequence = state.LastSequence
            };
        }
        var now = clock.GetUtcNow();
        var decision = CommandVerifier.Verify(signed, management, pin?.ClientId ?? "", now);
        switch (decision.Verdict)
        {
            case CommandVerdict.Ignored:
                log.WriteLine($"action command discarded reason={decision.Reason}");
                return new(CommandResult.Failed, "unavailable");
            case CommandVerdict.Rejected:
                SaveState(statePath, state with { LastSequence = decision.Sequence });
                log.WriteLine($"action command sequence={decision.Sequence} status=rejected reason={decision.Reason}");
                return new(CommandResult.Rejected, decision.Reason);
        }
        var command = decision.Command!;
        state = state with { LastSequence = command.Sequence };
        if (!RenewalLimits.TryStart(command, now, state.RenewalAttempts, state.ForcedRenewals,
            out var attempts, out var forced))
        {
            SaveState(statePath, state with { RenewalAttempts = attempts, ForcedRenewals = forced });
            log.WriteLine($"action command sequence={command.Sequence} status=rejected reason=rate-limited");
            return new(CommandResult.Rejected, "rate-limited");
        }
        // Record the sequence before the renewal starts, so that it can never run twice.
        state = state with { RenewalAttempts = attempts, ForcedRenewals = forced };
        SaveState(statePath, state);
        log.WriteLine($"action command sequence={command.Sequence} started");

        ManagedOutcome outcome;
        try
        {
            outcome = handler == null
                ? new(CommandResult.Failed, "unavailable")
                : (await handler(ManagedActionRequest.For(command))).Checked();
        }
        catch (Exception)
        {
            // Errors from the renewal code may contain sensitive local data.
            outcome = new(CommandResult.Failed, command.ChangesProgram ? "update-failed" : "renewal-failed");
        }
        if (!outcome.Started)
        {
            attempts = new(state.RenewalAttempts, StringComparer.Ordinal);
            forced = new(state.ForcedRenewals, StringComparer.Ordinal);
            RenewalLimits.Release(command, now, attempts, forced);
            try
            {
                SaveState(statePath, state with { RenewalAttempts = attempts, ForcedRenewals = forced });
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // The attempt keeps counting. That errs on the side of the limit.
            }
        }
        log.WriteLine($"action command sequence={command.Sequence} status={outcome.Status} reason={outcome.Reason}");
        return outcome;
    }

    /// <summary>The saved opt-in, or null when management is off or the file is not trusted.</summary>
    internal ActionPin? ReadPin()
    {
        try
        {
            var folder = Path.GetDirectoryName(pinPath)!;
            if (!File.Exists(pinPath) || !TrustedFolder(folder) || !TrustedFile(pinPath))
            {
                return null;
            }
            var bytes = ReadSmall(pinPath, MaxSmallFileBytes);
            var pin = bytes == null ? null : JsonSerializer.Deserialize(bytes, ActionSpoolJson.Default.ActionPin);
            if (pin is not { Key: not null, Capabilities: not null, ClientId: not null })
            {
                return null;
            }
            using var key = ManagementKey.Import(pin.Key);
            return key == null ? null : pin;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    /// <summary>Save or remove the opt-in. Called by service management with administrative rights.</summary>
    internal void SavePin(ActionPin? pin)
    {
        // Setup clears consent before a new client opts in. This may be the last
        // opportunity to associate a legacy counter with the previous trusted pin.
        if (ReadPin() is { } previous && previous.ClientId != pin?.ClientId)
        {
            BindLegacySequence(previous);
        }
        if (pin == null)
        {
            if (File.Exists(pinPath))
            {
                File.Delete(pinPath);
            }
            return;
        }
        CreatePrivateFolder(Path.GetDirectoryName(pinPath)!);
        WriteAtomic(pinPath, JsonSerializer.SerializeToUtf8Bytes(pin, ActionSpoolJson.Default.ActionPin));
    }

    private void BindLegacySequence(ActionPin previous)
    {
        var path = Path.Combine(stateFolder, "state.json");
        try
        {
            if (!TrustedFolder(stateFolder) || !File.Exists(path)) return;
            using var lease = LockState(path);
            var state = ReadState(path);
            if (state.SequenceClientId == null && state.SequenceKey == ManagementKey.Fingerprint(previous.Key))
            {
                SaveState(path, state with { SequenceClientId = previous.ClientId });
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or JsonException)
        {
            // Revoking consent must still work. Unattributed counters retain their high-water mark.
        }
    }

    // Pin migration must never overwrite a sequence or attempt recorded by an active service.
    private static FileStream LockState(string path)
    {
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = FileMode600;
        }
        return new FileStream(path + ".lock", options);
    }

    private ActionState ReadState(string path)
    {
        if (!File.Exists(path))
        {
            return new ActionState();
        }
        // An unreadable history fails closed: no command runs until it is repaired.
        var bytes = TrustedFile(path) ? ReadSmall(path, MaxSmallFileBytes) : null;
        return (bytes == null ? null : JsonSerializer.Deserialize(bytes, ActionSpoolJson.Default.ActionState))
            ?? throw new InvalidDataException("Action state unavailable.");
    }

    private static void SaveState(string path, ActionState state) =>
        WriteAtomic(path, JsonSerializer.SerializeToUtf8Bytes(state, ActionSpoolJson.Default.ActionState));

    private bool TrustedFolder(string path)
    {
        var folder = new DirectoryInfo(path);
        if (!folder.Exists || folder.LinkTarget != null)
        {
            return false;
        }
        return OperatingSystem.IsWindows() ||
            ((File.GetUnixFileMode(path) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0 && trustedOwner(path));
    }

    private bool TrustedFile(string path)
    {
        var file = new FileInfo(path);
        return file.Exists && file.LinkTarget == null && (OperatingSystem.IsWindows() ||
            ((File.GetUnixFileMode(path) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0 && trustedOwner(path)));
    }

    private void CreatePrivateFolder(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
        }
        else
        {
            Directory.CreateDirectory(path, DirectoryMode700);
        }
        if (!TrustedFolder(path))
        {
            throw new UnauthorizedAccessException();
        }
    }

    private static byte[]? ReadSmall(string path, int limit)
    {
        if (!File.Exists(path))
        {
            return null;
        }
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        var buffer = new byte[limit + 1];
        int total = 0, read;
        while (total < buffer.Length && (read = input.Read(buffer, total, buffer.Length - total)) > 0)
        {
            total += read;
        }
        return total > limit ? null : buffer[..total];
    }

    private static void WritePrivate(string path, byte[] content)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = FileMode600;
        }
        using var output = new FileStream(path, options);
        output.Write(content);
        output.Flush(flushToDisk: true);
    }

    private static void WriteAtomic(string path, byte[] content)
    {
        var temporary = path + ".new";
        File.Delete(temporary);
        WritePrivate(temporary, content);
        // Windows cannot replace a file while another process reads it. Each read is short.
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                File.Move(temporary, path, overwrite: true);
                return;
            }
            catch (Exception e) when (OperatingSystem.IsWindows() && attempt < 20 &&
                e is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(50);
            }
        }
    }
}
