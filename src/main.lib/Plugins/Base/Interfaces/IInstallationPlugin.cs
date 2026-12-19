// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.DomainObjects;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.Interfaces
{
    /// <summary>
    /// Does the actual work
    /// </summary>
    public interface IInstallationPlugin : IPlugin
    {
        /// <summary>
        /// Install the certificate.
        /// </summary>
        /// <returns>False marks the order as failed and lets subsequent installers run.</returns>
        Task<bool> Install(Dictionary<Type, StoreInfo> storeInfo, ICertificateInfo newCertificateInfo, ICertificateInfo? oldCertificateInfo);
    }
}
