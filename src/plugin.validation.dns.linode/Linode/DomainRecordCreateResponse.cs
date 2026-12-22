// Modified by the FastACME project from simple-acme.
namespace PKISharp.WACS.Plugins.ValidationPlugins.Linode
{
    internal class DomainRecordCreateResponse
    {
        public int Id { get; set; }
        public string? Name { get; set; }
        public string? Target { get; set; }
        public string? Type { get; set; }
        public object? Errors { get; set; }
    }
}
