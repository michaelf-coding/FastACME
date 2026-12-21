// Modified by the FastACME project from simple-acme.
using FastACME.Updates;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients
{
    /// <summary>
    /// A release that is newer than the installed version
    /// </summary>
    /// <param name="Security">This release, or one between it and the installed version, fixes a security problem</param>
    internal sealed record AvailableUpdate(Version Version, bool Security)
    {
        public string Title => $"FastACME {Version}{(Security ? " (security release)" : "")}";
        public string Notes => $"{UpdateManifest.Releases(UpdateManifest.FastAcme)}/tag/v{Version}";
    }

    /// <summary>
    /// Result of earlier checks. Only used to inform people, so an
    /// installation always has to verify the manifest again.
    /// </summary>
    internal sealed record UpdateCheckState
    {
        /// <summary>Last check, whether it succeeded or not</summary>
        public DateTimeOffset AttemptedAt { get; init; }

        /// <summary>Last check that returned a verified manifest</summary>
        public DateTimeOffset? CheckedAt { get; init; }

        /// <summary>Highest release seen. Never decreases, so an old manifest cannot hide a newer release.</summary>
        public string? Latest { get; init; }

        /// <summary>Highest security release seen</summary>
        public string? LatestSecurity { get; init; }

        /// <summary>Release that the scheduled run has already sent notifications for</summary>
        public string? Notified { get; init; }
    }

    [JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true)]
    [JsonSerializable(typeof(UpdateCheckState))]
    internal partial class UpdateJson : JsonSerializerContext { }

    /// <summary>
    /// Checks for new releases with the signed update manifest
    /// </summary>
    internal class UpdateClient(ILogService log, IProxyService proxy, ISettings settings, NotificationService notifications)
    {
        // The scheduled task starts up to four hours after a fixed time, so two daily runs can be
        // twenty hours apart. The margin prevents that every second run is skipped.
        internal static readonly TimeSpan Interval = TimeSpan.FromHours(18);

        private static readonly string Download = $"{UpdateManifest.Releases(UpdateManifest.FastAcme)}/latest/download/";
        private bool _shown;

        internal Func<byte[], byte[], UpdateManifest> Verify { get; init; } =
            (manifest, signature) => UpdateManifest.Verify(manifest, signature, UpdateManifest.FastAcme);
        internal TimeProvider Clock { get; init; } = TimeProvider.System;
        internal Version InstalledVersion { get; init; } = VersionService.SoftwareVersion;
        internal string InstalledDisplayVersion { get; init; } = VersionService.DisplayVersion;

        private string StatePath => Path.Combine(settings.Client.ConfigRoot, "update-check.json");

        /// <summary>
        /// Check on request, regardless of the setting and the last check
        /// </summary>
        public async Task CheckNow()
        {
            var (state, success) = await Refresh(ReadState(), requested: true);
            if (Available(state) is { } update)
            {
                Show(update);
            }
            else if (success)
            {
                log.Information("FastACME {version} is the latest release.", InstalledDisplayVersion);
            }
        }

        /// <summary>
        /// Show an available update when the program starts interactively
        /// </summary>
        public async Task CheckInteractive()
        {
            if (_shown || !settings.Client.UpdateCheck)
            {
                return;
            }
            _shown = true;
            if (Available(await RefreshIfDue()) is { } update)
            {
                Show(update);
            }
        }

        /// <summary>
        /// Check during the scheduled run and send notifications once for each release
        /// </summary>
        public async Task CheckScheduled()
        {
            if (!settings.Client.UpdateCheck)
            {
                return;
            }
            var state = await RefreshIfDue();
            if (Available(state) is not { } update || state.Notified == update.Version.ToString())
            {
                return;
            }
            log.Warning("{update} is available. The installed version is {installed}. See {url}",
                update.Title, InstalledDisplayVersion, update.Notes);
            // After a failure the next scheduled run tries again
            if (await notifications.NotifyUpdate(update))
            {
                WriteState(state with { Notified = update.Version.ToString() });
            }
        }

        private void Show(AvailableUpdate update) =>
            log.Information("{update} is available. Install it with wacs --update. See {url}", update.Title, update.Notes);

        private async Task<UpdateCheckState> RefreshIfDue()
        {
            var state = ReadState();
            // A time in the future means that the clock was changed
            return (Clock.GetUtcNow() - state.AttemptedAt).Duration() < Interval
                ? state
                : (await Refresh(state, requested: false)).State;
        }

        private async Task<(UpdateCheckState State, bool Success)> Refresh(UpdateCheckState state, bool requested)
        {
            var now = Clock.GetUtcNow();
            var success = false;
            state = state with { AttemptedAt = now };
            try
            {
                var manifest = await FetchLatest();
                state = state with
                {
                    CheckedAt = now,
                    Latest = Highest(state.Latest, manifest.Version),
                    LatestSecurity = manifest.Security ? Highest(state.LatestSecurity, manifest.Version) : state.LatestSecurity
                };
                success = true;
            }
            catch (UpdateManifestException ex)
            {
                log.Warning("The update information from {url} was ignored. {message}", Download, ex.Message);
            }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
            {
                Report("The latest release has no update information. See {url}", UpdateManifest.Releases(UpdateManifest.FastAcme));
            }
            catch (Exception ex)
            {
                // Hosts without internet access are common, so this is no reason for a daily warning
                Report("Unable to check for updates: {message}", ex.Message);
            }
            WriteState(state);
            return (state, success);

            void Report(string message, params object?[] items)
            {
                if (requested)
                {
                    log.Warning(message, items);
                }
                else
                {
                    log.Debug(message, items);
                }
            }
        }

        /// <summary>
        /// Newer release found by an earlier check
        /// </summary>
        public AvailableUpdate? Known() => settings.Client.UpdateCheck ? Available(ReadState()) : null;

        /// <summary>
        /// Download and verify the manifest of the latest release
        /// </summary>
        public async Task<UpdateManifest> FetchLatest()
        {
            using var client = await proxy.GetHttpsOnlyHttpClient();
            client.Timeout = TimeSpan.FromSeconds(10);
            client.MaxResponseContentBufferSize = UpdateManifest.MaxManifestBytes;
            var manifest = await client.GetByteArrayAsync(Download + UpdateManifest.FileName);
            var signature = await client.GetByteArrayAsync(Download + UpdateManifest.SignatureName);
            return Verify(manifest, signature);
        }

        private AvailableUpdate? Available(UpdateCheckState state) =>
            Newer(state.Latest) is { } latest ? new(latest, Newer(state.LatestSecurity) != null) : null;

        private Version? Newer(string? version) =>
            UpdateManifest.TryParseVersion(version, out var parsed) &&
            IsNewerStable(parsed, InstalledVersion, InstalledDisplayVersion) ? parsed : null;

        private static string Highest(string? known, Version version) =>
            (UpdateManifest.TryParseVersion(known, out var parsed) && parsed > version ? parsed : version).ToString();

        // The manifest describes a stable release. A stable release of the same
        // numeric version supersedes a local release candidate.
        internal static bool IsNewerStable(Version latest, Version current, string displayVersion)
        {
            static Version Normalize(Version v) => new(v.Major, v.Minor, Math.Max(0, v.Build), Math.Max(0, v.Revision));
            var difference = Normalize(latest).CompareTo(Normalize(current));
            return difference > 0 || (difference == 0 && displayVersion.Contains('-'));
        }

        private UpdateCheckState ReadState()
        {
            try
            {
                if (File.Exists(StatePath))
                {
                    using var stream = File.OpenRead(StatePath);
                    return JsonSerializer.Deserialize(stream, UpdateJson.Default.UpdateCheckState) ?? new();
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                log.Debug("Unable to read {path}: {message}", StatePath, ex.Message);
            }
            return new();
        }

        private void WriteState(UpdateCheckState state)
        {
            var temporary = Path.Combine(settings.Client.ConfigRoot, Path.GetRandomFileName());
            try
            {
                using (var stream = FileInfoExtensions.CreateFile(temporary, ownerOnly: true))
                {
                    JsonSerializer.Serialize(stream, state, UpdateJson.Default.UpdateCheckState);
                }
                File.Move(temporary, StatePath, overwrite: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Expected for a limited user
                log.Debug("Unable to write {path}: {message}", StatePath, ex.Message);
                try
                {
                    File.Delete(temporary);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    log.Debug("Unable to delete {path}: {message}", temporary, e.Message);
                }
            }
        }
    }
}
