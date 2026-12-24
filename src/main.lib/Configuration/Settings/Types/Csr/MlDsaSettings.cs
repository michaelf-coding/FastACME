using System.Collections.Generic;

namespace PKISharp.WACS.Configuration.Settings.Types.Csr
{
    public interface IMlDsaSettings
    {
        /// <summary>
        /// The parameter set to use for ML-DSA certificates.
        /// </summary>
        string ParameterSet { get; }
    }

    internal class InheritMlDsaSettings(params IEnumerable<MlDsaSettings?> chain) : InheritSettings<MlDsaSettings>(chain), IMlDsaSettings
    {
        public string ParameterSet => Get(x => x.ParameterSet) ?? "ML-DSA-44";
    }

    public class MlDsaSettings
    {
        [SettingsValue(
            Default = "ML-DSA-44",
            Description = "The parameter set to use for ML-DSA keys. This should be one supported by your ACME provider: ML-DSA-44, ML-DSA-65 or ML-DSA-87.")]
        public string? ParameterSet { get; set; }
    }
}
