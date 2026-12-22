// Modified by the FastACME project from simple-acme.
using System;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns.Internal.Models;

internal sealed record HetznerRecord(string ZoneId, string Name, string Value)
{
    public string Comment { get; } = $"FastACME validation {Guid.NewGuid():N}";
    public string Path => $"zones/{ZoneId}/rrsets/{Uri.EscapeDataString(Name)}/TXT";
}
