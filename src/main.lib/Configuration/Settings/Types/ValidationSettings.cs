using PKISharp.WACS.Configuration.Settings.Types.Validation;
using System.Collections.Generic;
using System.Linq;

namespace PKISharp.WACS.Configuration.Settings.Types
{
    public interface IValidationSettings
    {
        /// <summary>
        /// Default plugin to select in the Advanced menu (if
        /// supported for the target), or when nothing is 
        /// specified on the command line.
        /// </summary>
        string DefaultValidation { get; }

        /// <summary>
        /// Default plugin type, e.g. HTTP-01 (default), DNS-01, etc.
        /// </summary>
        string? DefaultValidationMode { get; }

        /// <summary>
        /// Gets the DNS settings.
        /// </summary>
        IDnsSettings Dns { get; }

        /// <summary>
        /// Settings for multithreading
        /// </summary>
        IMultiThreadingSettings Parallelism { get; }

        /// <summary>
        /// Settings for HTTP validation
        /// </summary>
        IHttpSettings Http { get; }

        /// <summary>
        /// Settings for TLS validation
        /// </summary>
        ITlsSettings Tls { get; }

        /// <summary>
        /// Continue with a warning when a validation plugin
        /// cannot use an encrypted connection to its server
        /// </summary>
        bool AllowInsecureTransport { get; }

        /// <summary>
        /// Only connect to SFTP servers with a host key
        /// that was provided or confirmed by the user
        /// </summary>
        bool RequirePinnedHostKey { get; }
    }

    internal class InheritValidationSettings(params IEnumerable<ValidationSettings?> chain) : InheritSettings<ValidationSettings>(chain), IValidationSettings
    {
        public string DefaultValidation => Get(x => x.DefaultValidation) ?? "selfhosting";
        public string? DefaultValidationMode => Get(x => x.DefaultValidationMode);
        public IHttpSettings Http => new InheritHttpSettings(Chain.Select(c => c?.Http));
        public IDnsSettings Dns => new InheritDnsSettings(Chain.Select(c => c?.Dns));
        public ITlsSettings Tls => new InheritTlsSettings(Chain.Select(c => c?.Tls));
        public IMultiThreadingSettings Parallelism => new InheritMultiThreadingSettings(Chain.Select(c => c?.Parallelism));
        public bool AllowInsecureTransport => Get(x => x.AllowInsecureTransport) ?? false;
        public bool RequirePinnedHostKey => Get(x => x.RequirePinnedHostKey) ?? false;
    }

    public class ValidationSettings
    {
        [SettingsValue(
            Description = "Default validation plugin.",
            NullBehaviour = "equivalent to <code>\"selfhosting\"</code>, with <code>\"filesystem\"</code> as backup for unprivileged users.")]
        public string? DefaultValidation { get; set; }

        [SettingsValue(
            Description = "Default validation method.",
            NullBehaviour = "equivalent to <code>\"http-01\"</code>")]
        public string? DefaultValidationMode { get; set; }

        [SettingsValue(
            Default = "false",
            Description = "Allow the FTP, REST and WebDav validation plugins to connect without TLS, or to an FTPS server whose certificate does not pass validation, and the Czechia, Level27 and Webnames plugins to use a base address that starts with <code>http://</code>. A warning is logged on every run that uses this. The preferred alternative for an FTPS server with a self-signed certificate is the <code>‑‑ftp-thumbprint</code> option.",
            Warning = "Credentials and validation files are sent without encryption or server verification while this is enabled.")]
        public bool? AllowInsecureTransport { get; set; }

        [SettingsValue(
            Default = "false",
            Description = "Only connect to an SFTP server when the SHA-256 fingerprint of its host key was provided with <code>‑‑sftp-hostkey</code> or confirmed interactively. When <code>false</code>, the key that the server presents while a renewal is created without that option is stored and required from then on.")]
        public bool? RequirePinnedHostKey { get; set; }

        public DnsSettings? Dns { get; set; }
        public HttpSettings? Http { get; set; }
        public TlsSettings? Tls { get; set; }
        public MultiThreadingSettings? Parallelism { get; set; }

        #region Backwards compatibility


        [SettingsValue(Hidden = true)]
        public bool? DisableMultiThreading { get; set; }

        [SettingsValue(Hidden = true)]
        public int? ParallelBatchSize { get; set; }

        [SettingsValue(Hidden = true)]
        public bool? CleanupFolders { get; set; }

        [SettingsValue(Hidden = true)]
        public bool? PreValidateDns { get; set; }

        [SettingsValue(Hidden = true)]
        public int? PreValidateDnsRetryCount { get; set; }

        [SettingsValue(Hidden = true)]
        public int? PreValidateDnsRetryInterval { get; set; }

        [SettingsValue(Hidden = true)] 
        public bool? PreValidateDnsLocal { get; set; }

        [SettingsValue(Hidden = true)]
        public int? DnsPropagationDelay { get; set; }

        [SettingsValue(Hidden = true)]
        public bool? AllowDnsSubstitution { get; set; }

        [SettingsValue(Hidden = true)]
        public List<string>? DnsServers { get; set; }

        [SettingsValue(Hidden = true)]
        public FtpSettings? Ftp { get; set; }

        #endregion
    }
}