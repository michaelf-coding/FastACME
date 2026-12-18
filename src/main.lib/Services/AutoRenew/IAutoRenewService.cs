using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    internal interface IAutoRenewService
    {
        bool ConfirmAutoRenew();
        Task SetupAutoRenew(RunLevel runLevel);
        Task EnsureAutoRenew(RunLevel runLevel);

        /// <summary>
        /// Log a warning when a task exists and the install
        /// location fails the ownership and permission check
        /// </summary>
        void CheckInstallLocation();
    }
}