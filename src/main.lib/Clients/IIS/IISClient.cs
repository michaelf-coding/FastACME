// Modified by the FastACME project from simple-acme.
using Microsoft.Web.Administration;
using Microsoft.Win32;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.ServiceProcess;

namespace PKISharp.WACS.Clients.IIS
{
    internal class IISClient : IIISClient<IISSiteWrapper, IISBindingWrapper>, IDisposable
    {
        public const string DefaultBindingPortFormat = "443"; 
        public const int DefaultBindingPort = 443;
        public const string DefaultBindingIp = "*";

        public Version Version { get; set; }

        private readonly ILogService _log;
        private bool _iisInstalled;
        private ServerManager? _serverManager;
        private List<IISSiteWrapper>? _sites = null;

        public IISClient(ILogService log, AdminService adminService)
        {
            _log = log;
            Version = GetIISVersion(adminService);
        }

        /// <summary>
        /// Single reference to the ServerManager
        /// </summary>
        private ServerManager? ServerManager
        {
            get
            {
                if (_serverManager == null)
                {
                    if (Version.Major > 0)
                    {
                        try
                        {
                            _serverManager = new ServerManager();
                        } 
                        catch
                        {
                            _log.Error($"Unable to create an IIS ServerManager");
                        }
                        _sites = null;
                    }
                }
                return _serverManager;
            }
        }

        /// <summary>
        /// Commit changes to server manager and remove the 
        /// reference to the cached version because it might
        /// be the cause of some bug to keep using the same
        /// ServerManager to commit multiple changes
        /// </summary>
        private void Commit()
        {
            if (_serverManager != null)
            {
                try
                {
                    _serverManager.CommitChanges();
                }
                catch
                {
                    // We will still set ServerManager to null
                    // so that at least a new one will be created
                    // for the next time
                    Refresh();
                    throw;
                }
                Refresh();
            }
        }

        public void Refresh()
        {
            _sites = null;
            if (_serverManager != null)
            {
                _serverManager.Dispose();
                _serverManager = null;
            }
        }

        #region _ Basic retrieval _

        IEnumerable<IIISSite> IIISClient.Sites => Sites;
        IIISSite IIISClient.GetSite(long id, IISSiteType? type) => GetSite(id, type);
        public bool HasWebSites => Version.Major > 0 && Sites.Any(w => w.Type == IISSiteType.Web);
        public bool HasFtpSites => Version >= new Version(7, 5) && Sites.Any(w => w.Type == IISSiteType.Ftp);

        public IEnumerable<IISSiteWrapper> Sites
        {
            get
            {
                if (ServerManager == null)
                {
                    return [];
                }
                _sites ??= [.. ServerManager.Sites.AsEnumerable().
                       Select(x => new IISSiteWrapper(x)).
                       Where(s =>
                       {
                           switch (s.Type)
                           {
                               case IISSiteType.Ftp:
                                   return true;
                               case IISSiteType.Web:
                                   try
                                   {
                                       return s.Site.State == ObjectState.Started;
                                   }
                                   catch (Exception ex)
                                   {
                                       // Prevent COMExceptions such as misconfigured
                                       // application pools from crashing the whole 
                                       _log.Warning(ex, "Unable to determine state for Site {id}", s.Id);
                                       return false;
                                   }
                               default:
                                   return false;
                           }
                       }).
                       OrderBy(s => s.Name)];
                return _sites;
            }
        }

        public IISSiteWrapper GetSite(long id, IISSiteType? type)
        {
            var ret = Sites.
                Where(s => s.Site.Id == id).
                FirstOrDefault() ?? 
                throw new Exception($"Unable to find IIS SiteId #{id}");

            if (type != null && ret.Type != type)
            {
                throw new Exception($"IIS SiteId #{id} is not of the expected type {type}");
            }
            return ret;
        }

        #endregion

        #region _ Https Install _

        public IISBindingUpdaterContext UpdateHttpSite(
            IEnumerable<Identifier> identifiers, 
            BindingOptions bindingOptions,
            byte[]? oldCertificate,
            IEnumerable<Identifier>? allIdentifiers)
        {
            var updater = new IISHttpBindingUpdater<IISSiteWrapper, IISBindingWrapper>(this, _log);
            var context = new IISBindingUpdaterContext()
            {
                PartIdentifiers = identifiers,
                BindingOptions = bindingOptions,
                AllIdentifiers = allIdentifiers,
                PreviousCertificate = oldCertificate,
            };
            updater.AddOrUpdateBindings(context);
            if (context.TouchedBindings > 0)
            {
                _log.Information("Committing {count} {type} binding changes to IIS", context.TouchedBindings, "https");
                Commit();
            }
            else
            {
                _log.Debug("No bindings have been changed");
            }
            return context;
        }

        public IIISBinding AddBinding(IISSiteWrapper site, BindingOptions options)
        {
            var newBinding = site.Site.Bindings.CreateElement("binding");
            newBinding.BindingInformation = options.Binding;
            newBinding.CertificateStoreName = options.Store;
            newBinding.CertificateHash = options.Thumbprint?.ToArray();
            newBinding.Protocol = "https";
            if (options.Flags > 0)
            {
                newBinding.SetAttributeValue("sslFlags", options.Flags);
            }
            site.Site.Bindings.Add(newBinding);
            return new IISBindingWrapper(newBinding, true);
        }

        public void UpdateBinding(IISSiteWrapper site, IISBindingWrapper existingBinding, BindingOptions options)
        {
            // Replace instead of change binding because of #371
            var handled = new[] {
                "protocol",
                "bindingInformation",
                "sslFlags",
                "certificateStoreName",
                "certificateHash"
            };
            var replacement = site.Site.Bindings.CreateElement("binding");
            replacement.BindingInformation = existingBinding.BindingInformation;
            replacement.CertificateStoreName = options.Store;
            replacement.CertificateHash = options.Thumbprint?.ToArray();
            replacement.Protocol = existingBinding.Protocol;
            foreach (var attr in existingBinding.Binding.Attributes)
            {
                try
                {
                    if (!handled.Contains(attr.Name) && attr.Value != null)
                    {
                        replacement.SetAttributeValue(attr.Name, attr.Value);
                    }
                }
                catch (Exception ex)
                {
                    _log.Warning(ex, "Unable to set attribute {name} on new binding: {ex}", attr.Name, ex.Message);
                }
            }

            if (options.Flags > 0)
            {
                replacement.SetAttributeValue("sslFlags", options.Flags);
            }
            site.Site.Bindings.Remove(existingBinding.Binding);
            site.Site.Bindings.Add(replacement);
        }

        #endregion

        #region _ Ftps Install _

        public IISBindingUpdaterContext UpdateFtpSite(long? id, string? newStore, ICertificateInfo newCertificate, ICertificateInfo? oldCertificate)
        {
            var updater = new IISFtpBindingUpdater(_log, ReadFtpBindings, Commit);
            return updater.Update(id, new(newCertificate.Thumbprint, newStore), oldCertificate?.Thumbprint);
        }

        internal static ConfigurationElement? FtpSsl(ConfigurationElement site) =>
            site.Schema.ChildElementSchemas.Any(s => s.Name == "ftpServer")
                ? site.GetChildElement("ftpServer").GetChildElement("security").GetChildElement("ssl")
                : null;

        private static IISCertificateBinding FtpCertificate(ConfigurationElement ssl) =>
            new(ssl.GetAttributeValue("serverCertHash")?.ToString(), ssl.GetAttributeValue("serverCertStoreName")?.ToString());

        private IEnumerable<IISFtpBinding> ReadFtpBindings()
        {
            static IISFtpBinding Binding(long? id, string name, ConfigurationElement ssl) =>
                new(id, name, FtpCertificate(ssl), certificate =>
                {
                    ssl.SetAttributeValue("serverCertHash", certificate.Thumbprint);
                    ssl.SetAttributeValue("serverCertStoreName", certificate.Store);
                });

            Refresh();
            if (ServerManager == null)
            {
                yield break;
            }
            if (FtpSsl(ServerManager.SiteDefaults) is { } defaults)
            {
                yield return Binding(null, "default", defaults);
            }
            foreach (var site in Sites.Where(s => s.Type == IISSiteType.Ftp))
            {
                if (FtpSsl(site.Site) is { } ssl)
                {
                    yield return Binding(site.Id, site.Name, ssl);
                }
            }
        }

        IEnumerable<IISCertificateBinding> IIISClient.GetConfiguredCertificates()
        {
            if (!_iisInstalled)
            {
                yield break;
            }

            // Use a fresh, unfiltered snapshot. The installation view omits
            // stopped sites and can be empty while the services are stopped.
            // Let read errors reach the caller so cleanup cannot remove a
            // certificate when its configuration could not be checked.
            using var manager = new ServerManager();
            if (FtpSsl(manager.SiteDefaults) is { } defaults)
            {
                yield return FtpCertificate(defaults);
            }
            foreach (var site in manager.Sites)
            {
                foreach (var binding in site.Bindings.Where(b => b.Protocol == "https"))
                {
                    if (binding.CertificateHash is { Length: > 0 } hash)
                    {
                        yield return new(Convert.ToHexString(hash), binding.CertificateStoreName);
                    }
                }
                if (FtpSsl(site) is { } ssl)
                {
                    yield return FtpCertificate(ssl);
                }
            }
        }

        #endregion

        /// <summary>
        /// Determine IIS version based on registry
        /// </summary>
        /// <returns></returns>
        private Version GetIISVersion(AdminService adminService)
        {
            // Obviously...
            if (!OperatingSystem.IsWindows())
            {
                return new Version(0, 0);
            }

            // A failed query cannot establish that IIS is absent.
            _iisInstalled = true;
            try
            {
                var services = ServiceController.GetServices();
                try
                {
                    var installed = false;
                    var running = false;
                    foreach (var service in services)
                    {
                        var name = service.ServiceName;
                        if (!name.Equals("W3SVC", StringComparison.OrdinalIgnoreCase) &&
                            !name.Equals("FTPSVC", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                        installed = true;
                        var status = service.Status;
                        _log.Verbose("{service} detected, status {status}", name, status);
                        running |= status == ServiceControllerStatus.Running;
                    }
                    _iisInstalled = installed;
                    if (!running)
                    {
                        return new Version(0, 0);
                    }
                }
                finally
                {
                    foreach (var service in services)
                    {
                        service.Dispose();
                    }
                }
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "Unable to scan for services");
            }
            try
            {
                // Try to create a ServerManager object and read from it
                if (adminService.IsAdmin)
                {
                    using var x = new ServerManager();
                    _ = x.ApplicationDefaults;
                }
            }
            catch (Exception ex)
            {
                // Assume no IIS if we're not able to use the server manager
                _log.Verbose("IIS ServerManager exception: {message}", ex.Message);
                return new Version(0, 0);
            }

            // Looks like IIS is working, now lets see if we can determine the version
            try
            {
                using var componentsKey = Registry.LocalMachine.OpenSubKey(@"Software\Microsoft\InetStp", false);
                if (componentsKey != null)
                {
                    _ = int.TryParse(componentsKey.GetValue("MajorVersion", "-1")?.ToString() ?? "-1", out var majorVersion);
                    _ = int.TryParse(componentsKey.GetValue("MinorVersion", "-1")?.ToString() ?? "-1", out var minorVersion);
                    if (majorVersion != -1 && minorVersion != -1)
                    {
                        return new Version(majorVersion, minorVersion);
                    }
                }
            }
            catch (Exception ex)
            {
                _log.Verbose("Error reading IIS version fomr registry: {message}", ex.Message);
            }
            _log.Verbose("Unable to detect IIS version, making assumption");
            return new Version(10, 0);

        }

        #region IDisposable

        private bool disposedValue = false; // To detect redundant calls

        protected virtual void Dispose(bool disposing)
        {
            if (!disposedValue)
            {
                if (disposing)
                {
                    _serverManager?.Dispose();
                }
                disposedValue = true;
            }
        }

        public void Dispose() => Dispose(true);

        #endregion

    }
}
