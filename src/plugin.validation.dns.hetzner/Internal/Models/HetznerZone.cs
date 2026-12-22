// Modified by the FastACME project from simple-acme.
using System.Globalization;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns.Internal.Models;

internal sealed record HetznerZone(string Id, string Name)
{
    public HetznerZone(long id, string name)
        : this(id.ToString(CultureInfo.InvariantCulture), name)
        { }
}
