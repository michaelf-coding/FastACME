// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.IIS;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.StorePlugins;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.InstallationPlugins
{
    [IPlugin.Plugin1<
        IISOptions, IISOptionsFactory, 
        IISCapability, WacsJsonPlugins, IISArguments>
        (ID, Trigger, "Create or update bindings in IIS", Name = "Manage IIS bindings")]
    [IPlugin.Plugin<
        IISFtpOptions, IISFTPOptionsFactory,
        IISCapability, WacsJsonPlugins>
        ("13058a79-5084-48af-b047-634e0ee222f4",
        "IISFTP", "Create or update FTP bindings in IIS", Hidden = true)]
    internal class IIS(IISOptions options, IIISClient iisClient, ISettings settings, ILogService log, Target target) : IInstallationPlugin
    {
        internal const string Trigger = "IIS";
        internal const string ID = "ea6a5be3-f8de-4d27-a6bd-750b619b2ee2";

        Task<bool> IInstallationPlugin.Install(
            Dictionary<Type, StoreInfo> storeInfo,
            ICertificateInfo newCertificate,
            ICertificateInfo? oldCertificate)
        {
            // Store validation
            var centralSslForHttp = false;
            var centralSsl = storeInfo.ContainsKey(typeof(CentralSsl));
            var certificateStore = storeInfo.ContainsKey(typeof(CertificateStore));
            var certificateStoreName = (string?)null;
            if (certificateStore)
            {
                certificateStoreName = storeInfo[typeof(CertificateStore)].Path;
            }
            if (!centralSsl && !certificateStore)
            {
                // No supported store
                var errorMessage = "The IIS installation plugin requires the CertificateStore and/or CentralSsl store plugin";
                log.Error(errorMessage);
                throw new InvalidOperationException(errorMessage);
            }

            // Determine installation site which is used
            // to create new bindings if needed. This may
            // be an FTP site or a web site
            IISSiteType? installationType = null;
            if (options.SiteId != null)
            {
                try
                {
                    iisClient.Refresh();
                    installationType = iisClient.GetSite(options.SiteId.Value).Type;
                }
                catch (Exception ex)
                {
                    log.Error(ex, "Cannot confirm IIS installation site {id}. Check that it exists and is running.", options.SiteId);
                    return Task.FromResult(false);
                }
            }

            // Preserve the source metadata for other installation steps.
            IISSiteType DestinationType(TargetPart part) => installationType ?? part.SiteType ??
                (options is IISFtpOptions ? IISSiteType.Ftp : IISSiteType.Web);

            if (centralSsl)
            {
                centralSslForHttp = true;
                var supported = true;
                var reason = "";
                if (iisClient.Version.Major < 8)
                {
                    reason = "CentralSsl store requires IIS version 8.0 or higher";
                    supported = false;
                    centralSslForHttp = false;
                }
                if (target.Parts.Any(p => DestinationType(p) == IISSiteType.Ftp))
                {
                    reason = "CentralSsl store is not supported for FTP sites";
                    supported = false;
                }
                if (target.Parts.Any(p => p.Identifiers.OfType<IpIdentifier>().Any()))
                {
                    reason = "IIS IP bindings require CertificateStore. CentralSsl requires a DNS name.";
                    supported = false;
                    centralSslForHttp = false;
                }
                if (!supported && !certificateStore)
                {
                    // Only throw error if there is no fallback 
                    // available to the CertificateStore plugin.
                    log.Error(reason);
                    throw new InvalidOperationException(reason);
                } 
            }

            var bindingFlags = settings.Installation.IIS?.BindingFlags ?? SSLFlags.None;
            if (options.BindingFlags != null)
            {
                bindingFlags = SSLFlags.None;
                foreach (var part in options.BindingFlags)
                {
                    if (Enum.TryParse<SSLFlags>(part, true, out var flag))
                    {
                        bindingFlags |= flag;
                    }
                    else
                    {
                        log.Warning("Ignoring unrecognized binding flag {part}", part);
                    }
                }
            }
            bindingFlags &= SSLFlags.OptionalFlags;

            var failed = false;
            foreach (var part in target.Parts)
            {
                var siteId = options.SiteId ?? part.SiteId;
                var httpIdentifiers = part.Identifiers.Where(i => i is DnsIdentifier or IpIdentifier).ToList();
                var siteType = DestinationType(part);
                var bindingOptions = new BindingOptions(bindingFlags)
                {
                    SourceSiteId = siteType == IISSiteType.Web ? part.SiteId : null
                };

                // Pick between CentralSsl and CertificateStore
                bindingOptions = centralSslForHttp
                    ? bindingOptions.
                        WithFlags(SSLFlags.CentralCertStore | bindingOptions.Flags)
                    : bindingOptions.
                        WithThumbprint(newCertificate.GetHash()).
                        WithStore(certificateStoreName);

                switch (siteType)
                {
                    case IISSiteType.Web:
                        // Optionaly overrule the standard IP for new bindings 
                        if (!string.IsNullOrEmpty(options.NewBindingIp))
                        {
                            bindingOptions = bindingOptions.
                                WithIP(options.NewBindingIp);
                        }
                        // Optionaly overrule the standard port for new bindings 
                        if (options.NewBindingPort > 0)
                        {
                            bindingOptions = bindingOptions.
                                WithPort(options.NewBindingPort.Value);
                        }
                        if (siteId != null)
                        {
                            bindingOptions = bindingOptions.
                                WithSiteId(siteId);
                        }
                        failed |= iisClient.UpdateHttpSite(httpIdentifiers, bindingOptions, oldCertificate?.GetHash(), newCertificate.SanNames).Failed;
                        if (siteId != null || httpIdentifiers.Any(i => i is IpIdentifier))
                        {
                            iisClient.Refresh();
                            var bindings = iisClient.Sites
                                .Where(s => s.Type == IISSiteType.Web && (siteId == null || siteId == s.Id))
                                .SelectMany(s => s.Bindings)
                                .Where(b => IISBindingMatch.UsesCertificate(b, bindingOptions))
                                .ToList();
                            if (httpIdentifiers.Count == 0 ||
                                httpIdentifiers.Any(i => !bindings.Any(b => IISBindingMatch.Fits(b, i, bindingOptions.Flags) > 0)))
                            {
                                log.Error("Unable to confirm the new certificate on the requested HTTPS bindings in IIS site {id}", siteId);
                                failed = true;
                            }
                        }
                        if (certificateStore) 
                        {
                            failed |= iisClient.UpdateFtpSite(null, certificateStoreName, newCertificate, oldCertificate).Failed;
                        }
                        break;
                    case IISSiteType.Ftp:
                        // Update FTP site
                        if (siteId == null)
                        {
                            log.Error("FTP installation requires an IIS site ID");
                            return Task.FromResult(false);
                        }
                        failed |= iisClient.UpdateFtpSite(siteId, certificateStoreName, newCertificate, oldCertificate).Failed;
                        failed |= iisClient.UpdateHttpSite(httpIdentifiers, bindingOptions, oldCertificate?.GetHash(), newCertificate.SanNames).Failed;
                        break;
                    default:
                        log.Error("Unknown site type");
                        failed = true;
                        break;
                }
            }
            
            return Task.FromResult(!failed);
        }
    }
}
