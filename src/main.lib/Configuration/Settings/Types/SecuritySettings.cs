using System;
using System.Collections.Generic;

namespace PKISharp.WACS.Configuration.Settings.Types
{
    public interface ISecuritySettings
    {
        /// <summary>
        /// Uses Microsoft Data Protection API to encrypt 
        /// sensitive parts of the configuration, e.g. 
        /// passwords. This may be disabled to share 
        /// the configuration across a cluster of machines.
        /// </summary>
        bool EncryptConfig { get; }

        /// <summary>
        /// Apply a datetimestamp to the friendly name 
        /// of the generated certificates
        /// </summary>
        bool FriendlyNameDateTimeStamp { get; }
        bool AllowDangerousCertificateReparse { get; }

        /// <summary>
        /// Action when a configuration folder or file fails the
        /// ownership and permission check
        /// </summary>
        FolderTrustMode FolderTrust { get; }
    }

    public enum FolderTrustMode
    {
        Enforce,
        Warn
    }

    internal class InheritSecuritySettings(params IEnumerable<SecuritySettings?> chain) : InheritSettings<SecuritySettings>(chain), ISecuritySettings
    {
         public bool EncryptConfig => Get(x => x.EncryptConfig) ?? true;
         public bool FriendlyNameDateTimeStamp => Get(x => x.FriendlyNameDateTimeStamp) ?? true;
         public bool AllowDangerousCertificateReparse => Get(x => x.AllowDangerousCertificateReparse) ?? false;
         public FolderTrustMode FolderTrust => string.Equals(Get(x => x.FolderTrust)?.Trim(), nameof(FolderTrustMode.Warn), StringComparison.OrdinalIgnoreCase) ? FolderTrustMode.Warn : FolderTrustMode.Enforce;
    }

    public class SecuritySettings
    {
        [SettingsValue(
            Default = "true",
            Description = "Uses Microsoft Data Protection API to encrypt sensitive parts of the configuration (e.g. passwords) using the machine key. This may be disabled to share the configuration across a cluster of machines.",
            Warning = "Not supported on Linux.")]
        public bool? EncryptConfig { get; set; }

        [SettingsValue(
            Default = "true",
            Description = "Add the issue date and time to the friendly name of requested certificates. This feature should be disabled if you require full control over the final certificate friendly name.")]
        public bool? FriendlyNameDateTimeStamp { get; set; }

        [SettingsValue(
            Default = "false",
            Description = "Allow dangerous certificate reparsing with disabled limits if initial parsing fails. Only enable if you need compatibility with legacy or non-standard certificates.",
            Warning = "Disabling limits may reduce security. Use only if necessary.")]
        public bool? AllowDangerousCertificateReparse { get; set; }

        [SettingsValue(
            Default = "'Enforce'",
            Description = "Action when a configuration, log, cache or plugin folder, a server <code>settings.json</code>, a renewal file " +
            "or a plugin assembly fails the ownership and permission check. <code>Enforce</code> repairs the permissions where possible " +
            "and otherwise stops or skips the entry. <code>Warn</code> logs a warning and continues. The global <code>settings.json</code> " +
            "is always checked.",
            Warning = "<code>Warn</code> logs a warning on every run.")]
        public string? FolderTrust { get; set; }

        [SettingsValue(Hidden = true)]
        public bool? PrivateKeyExportable { get; set; }

        [SettingsValue(Hidden = true)]
        public int? RSAKeyBits { get; set; }

        [SettingsValue(Hidden = true)]
        public string? ECCurve { get; set; }
    }
}