// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings.Policy;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Services;
using System;
using System.IO;

namespace PKISharp.WACS.Configuration.Settings
{
    public class SettingsService
    {
        private const string _fileName = "settings.json";
        private readonly ILogService _log;
        private readonly FolderHelpers _folderHelpers;
        private readonly MainArguments? _arguments;
        private readonly Func<PolicySettings> _loadPolicy;
        private readonly InheritSettings _globalSettings = new();
        private readonly InheritSettings _settings = new();
        public ISettings Current => _settings;

        public SettingsService(ILogService log, ArgumentsParser parser)
            : this(log, parser, VersionService.SettingsPath, PolicySettings.Load) { }

        internal SettingsService(ILogService log, ArgumentsParser parser, string settingsPath, Func<PolicySettings>? loadPolicy = null)
        {
            _log = log;
            _loadPolicy = loadPolicy ?? (() => new());
            _folderHelpers = new FolderHelpers(log);

            if (!parser.ValidateMain())
            {
                return;
            }

            _arguments = parser.GetArguments<MainArguments>();
            if (_arguments == null)
            {
                return;
            }

            var globalSettings = LoadGlobalSettings(settingsPath);
            if (globalSettings == null)
            {
                return;
            }
            _globalSettings = globalSettings;
            _settings = globalSettings;

            Uri? defaultBaseUri;
            try
            {
                defaultBaseUri = ChooseBaseUri(_globalSettings, _arguments);
            }
            catch (InvalidOperationException ex)
            {
                _log.Error(ex.Message);
                return;
            }
            catch (Exception ex)
            {
                _log.Error(ex, "Error choosing ACME server");
                return;
            }

            if (IsInsecureEndpoint(defaultBaseUri))
            {
                _log.Warning("The ACME endpoint {uri} does not use HTTPS. Continuing because Acme.AllowInsecureBaseUri is enabled. " +
                    "Only use this for testing.", defaultBaseUri);
            }

            try
            {
                _settings = ForBaseUri(defaultBaseUri);
            }
            catch (Exception ex)
            {
                _log.Error(ex, "Error loading server settings for {baseUri}", defaultBaseUri);
                return;
            }

            // Configure disk logger
            _log.ApplyClientSettings(_settings.Client);
            _settings.Valid = true;
        }

        /// <summary>
        /// Get global settings from disk, and if they don't exist, try to create them from the template. If creation fails, return
        /// the template as a fallback to at least have some settings available. If loading or initialization fails, return
        /// <see langword="null"/> to indicate that settings are not available and the program should probably exit.
        /// </summary>
        /// <returns>The loaded global settings, or <see langword="null"/> if they cannot be ensured, loaded, or initialized.</returns>
        private InheritSettings? LoadGlobalSettings(string settingsPath)
        {
            var globalFile = EnsureGlobalSettingsFile(settingsPath);
            if (globalFile == null)
            {
                return null;
            }
            _log.Verbose("Loading {settingsFileName} from {path}", globalFile.Name, globalFile.Directory?.FullName);
            InheritSettings? ret;
            try
            {
                var policy = LoadPolicy();
                ret = InheritSettings.Create(Settings.Load(globalFile), policy.Settings);
            }
            catch (Exception ex)
            {
                _log.Error(ex, $"Unable to load global settings");
                while (ex.InnerException != null)
                {
                    _log.Error(ex.InnerException.Message);
                    ex = ex.InnerException;
                }
                return null;
            }
            var warnOnly = ret.Security.FolderTrust == FolderTrustMode.Warn;
            if (warnOnly)
            {
                _log.Warning("Security.FolderTrust is set to Warn. Folders and files that fail the ownership and permission check are used anyway. See {link}.", FolderHelpers.Troubleshooting);
            }
            try
            {
                _folderHelpers.EnsureFolderExists(ret.Client.ConfigRoot, "global configuration", true, warnOnly);
            }
            catch (InvalidOperationException ex)
            {
                _log.Error(ex.Message);
                return null;
            }
            catch (Exception ex)
            {
                _log.Error(ex, "Error initializing program");
                return null;
            }
            return ret;
        }

        /// <summary>
        /// Settings enforced with Group Policy. A policy that cannot be read
        /// stops the program, because it may restrict what is allowed.
        /// </summary>
        /// <returns></returns>
        private PolicySettings LoadPolicy()
        {
            var policy = _loadPolicy();
            foreach (var name in policy.Unknown)
            {
                _log.Warning("Policy {name} is not a setting of this version and is ignored", name);
            }
            if (policy.Names.Count > 0)
            {
                _log.Verbose("Settings enforced by policy: {names}", string.Join(", ", policy.Names));
            }
            return policy;
        }

        /// <summary>
        /// Switch the settings to a specific base URI, by
        /// loading the server configuration from disk and merging 
        /// it with global settings. For now this is private but
        /// in the future it could be exposed to allow switching between multiple
        /// endpoints without restarting the program.
        /// </summary>
        /// <param name="baseUri"></param>
        /// <returns></returns>
        private InheritSettings ForBaseUri(Uri baseUri)
        {
            _log.Verbose("Loading settings for {baseUri}", baseUri);
            _globalSettings.BaseUri = baseUri;
            var settings = LoadServerSettings(_globalSettings);
            if (settings != null)
            {
                _folderHelpers.EnsureFolderExists(settings.Client.ConfigRoot, "global configuration", true, settings.Security.FolderTrust == FolderTrustMode.Warn);
            }
            else
            {
                settings = _globalSettings;
            }
            var serverConfigPath = settings.Client.ConfigurationPath;
            var pathCompareMode =
                OperatingSystem.IsWindows() ?
                StringComparison.OrdinalIgnoreCase :
                StringComparison.Ordinal;
            var warnOnly = settings.Security.FolderTrust == FolderTrustMode.Warn;
            _folderHelpers.EnsureFolderExists(serverConfigPath, "server configuration", true, warnOnly);
            _folderHelpers.EnsureFolderExists(settings.Client.LogPath, "log", !settings.Client.LogPath.StartsWith(serverConfigPath, pathCompareMode), warnOnly);
            _folderHelpers.EnsureFolderExists(settings.Cache.CachePath, "cache", !settings.Cache.CachePath.StartsWith(serverConfigPath, pathCompareMode), warnOnly);
            return settings;
        }

        /// <summary>
        /// Only an absent override permits using the global settings as-is.
        /// An unreadable override may point at a different renewal directory.
        /// </summary>
        /// <param name="global"></param>
        /// <returns></returns>
        private InheritSettings? LoadServerSettings(InheritSettings global)
        {
            var settings = new FileInfo(Path.Combine(global.Client.ConfigurationPath, _fileName));
            try
            {
                // FileInfo.Exists also returns false for access errors and directories.
                if (File.GetAttributes(settings.FullName).HasFlag(FileAttributes.Directory))
                {
                    throw new InvalidDataException($"Expected a settings file at {settings.FullName}, found a directory.");
                }
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                _log.Verbose("No {settingsFileName} found at {path}", _fileName, global.Client.ConfigurationPath);
                return null;
            }
            _log.Verbose("Loading {settingsFileName} from {path}", _fileName, global.Client.ConfigurationPath);
            _folderHelpers.EnsureTrustedFile(settings, "server settings", global.Security.FolderTrust == FolderTrustMode.Warn);
            return global.MergeTyped(Settings.Load(settings), global.BaseUri);
        }

        /// <summary>
        /// Template file name depending on whether we 
        /// are running as a dotnet tool or not, and on the operating system.
        /// </summary>
        private static string TemplateName
        {
            get
            {
                var templateName = "settings_default.json";
                if (VersionService.DotNetTool)
                {
                    templateName = OperatingSystem.IsWindows() ? "settings.json" : "settings.linux.json";
                }
                return templateName;
            }
        }

        /// <summary>
        /// Figure out which file to use for global settings, and if it doesn't 
        /// exist, try to create it from the template. If creation fails, return 
        /// the template as a fallback to at least have some settings available.
        /// </summary>
        /// <returns></returns>
        private FileInfo? EnsureGlobalSettingsFile(string settingsPath)
        {
            var settings = new FileInfo(Path.Combine(settingsPath, _fileName));
            if (VersionService.DotNetTool && settings.Directory?.Exists == true)
            {
                // Installed as a tool the settings are loaded from the shared
                // application data folder instead of the program folder
                try
                {
                    _folderHelpers.EnsureFolderExists(settings.DirectoryName!, "settings", true);
                }
                catch (InvalidOperationException ex)
                {
                    _log.Error(ex.Message);
                    return null;
                }
            }
            if (!settings.Exists)
            {
                var settingsTemplate = new FileInfo(Path.Combine(VersionService.ResourcePath, TemplateName));
                if (!settingsTemplate.Exists)
                {
                    _log.Warning("Unable to locate {settings} in {path}", TemplateName, VersionService.ResourcePath);
                    return null;
                }
                else
                {
                    _log.Verbose("Copying {settingsFileTemplateName} to {settingsFileName}", TemplateName, _fileName);
                    try
                    {
                        if (!settings.Directory!.Exists)
                        {
                            PathTrust.CreateProtectedDirectory(settings.Directory.FullName);
                        }
                        settingsTemplate.CopyTo(settings.FullName);
                    }
                    catch (Exception ex)
                    {
                        _log.Warning(ex, "Unable to create {settingsFileName}, falling back to defaults. Try to run with elevated permissions to fix this issue.", _fileName);
                        settings = settingsTemplate;
                    }
                }
            }
            try
            {
                _folderHelpers.EnsureTrustedFile(settings, "settings");
            }
            catch (InvalidOperationException ex)
            {
                _log.Error(ex.Message);
                return null;
            }
            return settings;
        }

        /// <summary>
        /// Choose the base URI based on command line options and/or global settings defaults
        /// </summary>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException">The selected endpoint is missing or invalid.</exception>
        internal static Uri ChooseBaseUri(InheritSettings settings, MainArguments arguments)
        {
            if (!string.IsNullOrWhiteSpace(arguments.BaseUri))
            {
                return Uri.TryCreate(arguments.BaseUri, UriKind.Absolute, out var explicitUri) && IsEndpoint(explicitUri)
                    ? CheckTransport(explicitUri, "--baseuri")
                    : throw new InvalidOperationException("Invalid --baseuri. Specify an absolute HTTP or HTTPS endpoint.");
            }

            var selected = arguments.Test ? settings.Acme.DefaultBaseUriTest : settings.Acme.DefaultBaseUri;
            var key = arguments.Test ? "Acme.DefaultBaseUriTest" : "Acme.DefaultBaseUri";
            if (selected == null || !IsEndpoint(selected))
            {
                throw new InvalidOperationException($"Set {key} to an absolute HTTP or HTTPS endpoint before continuing.");
            }
            return CheckTransport(selected, key);

            Uri CheckTransport(Uri uri, string source) =>
                IsInsecureEndpoint(uri) && !settings.Acme.AllowInsecureBaseUri
                    ? throw new InvalidOperationException($"The ACME endpoint {uri} from {source} does not use HTTPS. " +
                        "Use an https:// endpoint, or set Acme.AllowInsecureBaseUri to connect to it anyway.")
                    : uri;

            static bool IsEndpoint(Uri uri) => uri.IsAbsoluteUri &&
                (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp) && uri.Host.Length > 0;
        }

        /// <summary>
        /// Plain HTTP endpoint on a host other than the local machine
        /// </summary>
        internal static bool IsInsecureEndpoint(Uri uri) => uri.Scheme == Uri.UriSchemeHttp && !uri.IsLoopback;
    }
}
