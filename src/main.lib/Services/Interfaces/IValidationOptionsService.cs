using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.Base.Options;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    public interface IValidationOptionsService
    {
        Task Encrypt();
        Task<ValidationPluginOptions?> GetValidationOptions(Identifier identifier);

        /// <summary>
        /// Save options that a plugin changed during validation
        /// </summary>
        /// <param name="options">Instance returned by <see cref="GetValidationOptions"/></param>
        /// <returns>False when the options are not part of the global options</returns>
        Task<bool> SaveChanges(ValidationPluginOptions options);
    }
}
