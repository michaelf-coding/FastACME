using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace FastACME.Updates;

/// <summary>A file that an update replaces or adds.</summary>
/// <param name="Path">Full path of the installed file.</param>
/// <param name="Backup">Name of the copy in the backup folder, or null when the update added the file.</param>
internal sealed record UpdatedFile(string Path, string? Backup);

/// <summary>The services that belong to this installation, as they were before an update.</summary>
/// <param name="Running">Names of the services that were running.</param>
/// <param name="Units">Path and text of each systemd unit file.</param>
/// <param name="Installed">False when no service runs this installation.</param>
/// <param name="Enabled">Independently enabled systemd units, when applicable.</param>
internal sealed record ServiceSnapshot(IReadOnlyList<string> Running, IReadOnlyDictionary<string, string> Units,
    bool Installed = true, IReadOnlyList<string>? Enabled = null)
{
    internal static ServiceSnapshot None { get; } = new([], new Dictionary<string, string>(), false);
}

/// <summary>
/// Describes how to return to the previous version. It is stored beside the backup, and in the
/// program folder for as long as files are being replaced.
/// </summary>
internal sealed record UpdateJournal
{
    public required string From { get; init; }
    public required string To { get; init; }

    /// <summary>False when the previous version cannot read data written by the new version.</summary>
    public required bool RollbackSafe { get; init; }

    /// <summary>Per-installation folder that holds the backup.</summary>
    public required string Folder { get; init; }
    public required string ProgramFolder { get; init; }
    public required string PluginFolder { get; init; }
    public required Uri BaseUri { get; init; }
    public required Guid Transaction { get; init; }

    /// <summary>Written before the replacement reporter can change data formats.</summary>
    public required bool StartingServices { get; init; }
    public required IReadOnlyList<UpdatedFile> Files { get; init; }
    public required ServiceSnapshot Services { get; init; }
}

/// <summary>What an installation reports about itself when it is started to test an update.</summary>
/// <param name="Renewals">Number of renewals that can be read.</param>
/// <param name="Plugins">Number of external plugin libraries that can be loaded.</param>
internal sealed record InstallationHealth(string Version, int Renewals, int Plugins);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(UpdateJournal))]
[JsonSerializable(typeof(InstallationHealth))]
internal sealed partial class UpdateJournalJson : JsonSerializerContext { }
