using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;

namespace PKISharp.WACS.Clients.IIS
{
    internal readonly record struct IISCertificateBinding(string? Thumbprint, string? Store)
    {
        internal bool Matches(IISCertificateBinding other) =>
            string.Equals(Thumbprint, other.Thumbprint, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(Store, other.Store, StringComparison.OrdinalIgnoreCase);
    }

    internal sealed record IISFtpBinding(long? SiteId, string Name, IISCertificateBinding Certificate, Action<IISCertificateBinding> Update);

    internal class IISFtpBindingUpdater(ILogService log, Func<IEnumerable<IISFtpBinding>> read, Action commit)
    {
        internal IISBindingUpdaterContext Update(long? siteId, IISCertificateBinding desired, string? previousThumbprint)
        {
            var context = new IISBindingUpdaterContext();
            var bindings = read().ToList();
            if (siteId != null && !bindings.Any(b => b.SiteId == siteId))
            {
                log.Error("Cannot find FTP installation site {id} in IIS", siteId);
                context.Failed = true;
                return context;
            }

            // A cached retry can supply the same certificate twice. Always compare
            // the selected site's actual certificate and store to the desired pair.
            var replacing = !string.IsNullOrEmpty(previousThumbprint) &&
                !string.Equals(previousThumbprint, desired.Thumbprint, StringComparison.OrdinalIgnoreCase);
            foreach (var binding in bindings)
            {
                var selected = siteId != null && binding.SiteId == siteId;
                var linked = replacing && string.Equals(binding.Certificate.Thumbprint, previousThumbprint, StringComparison.OrdinalIgnoreCase);
                if ((selected || linked) && !binding.Certificate.Matches(desired))
                {
                    log.Information(LogType.All, "Updating FTP site {name}", binding.Name);
                    binding.Update(desired);
                    context.UpdatedBindings.Add(binding.Name);
                }
            }

            if (context.TouchedBindings > 0)
            {
                log.Information("Committing {count} {type} site changes to IIS", context.TouchedBindings, "ftp");
                commit();
                if (siteId != null && !read().Any(b => b.SiteId == siteId && b.Certificate.Matches(desired)))
                {
                    log.Error("Cannot confirm the new FTP certificate and store on IIS site {id}", siteId);
                    context.Failed = true;
                }
            }
            return context;
        }
    }
}
