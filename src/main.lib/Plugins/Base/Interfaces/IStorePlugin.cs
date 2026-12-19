// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.DomainObjects;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.Interfaces
{
    public interface IStorePlugin : IPlugin
    {
        /// <summary>
        /// Persist the certificate. Throw if a required write fails.
        /// </summary>
        /// <returns>Optional metadata for installation steps. A null result still indicates success.</returns>
        Task<StoreInfo?> Save(ICertificateInfo certificateInfo, IFriendlyNameInfo nameInfo);

        /// <summary>
        /// Remove certificate from persisted storage
        /// </summary>
        /// <param name="certificateInfo"></param>
        Task Delete(ICertificateInfo certificateInfo, IFriendlyNameInfo nameInfo);
    }
}
