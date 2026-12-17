using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    /// <summary>
    /// Reprotects plugin data stored outside the renewal and validation options.
    /// </summary>
    public interface IPluginDataProtection
    {
        Task Encrypt();
    }
}
