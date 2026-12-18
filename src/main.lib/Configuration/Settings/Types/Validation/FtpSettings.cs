using System.Collections.Generic;

namespace PKISharp.WACS.Configuration.Settings.Types.Validation
{
    /// <summary>
    /// Settings for FTP validation
    /// </summary>
    public interface IFtpSettings
    {
        /// <summary>
        /// Legacy flag retained to warn users who requested GnuTLS.
        /// </summary>
        bool UseGnuTls { get; }
    }

    internal class InheritFtpSettings(params IEnumerable<FtpSettings?> chain) : InheritSettings<FtpSettings>(chain), IFtpSettings
    {
        public bool UseGnuTls => Get(x => x.UseGnuTls) ?? false;
    }

    public class FtpSettings
    {
        [SettingsValue(Hidden = true)]
        public bool? UseGnuTls { get; set; }
    }
}