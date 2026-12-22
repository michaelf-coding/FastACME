// Modified by the FastACME project from simple-acme.
namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns.Internal.Models.Dto;

internal sealed record RRSet(string Name, string Type, RRSet.RecordValue[] Records)
{
    internal sealed record RecordValue(string Value, string? Comment);
}
