// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS
{
    internal class RenewalRevoker(
        ExceptionHandler exceptionHandler,
        ICacheService cacheService,
        IRenewalStore renewalStore,
        ILogService log,
        OrderManager orderManager,
        AcmeClientManager clientManager,
        DueDateStaticService dueDate,
        NotificationService notification) : IRenewalRevoker
    {

        /// <summary>
        /// Shared code for command line and renewal manager
        /// </summary>
        /// <param name="renewals"></param>
        /// <returns></returns>
        public async Task RevokeCertificates(IEnumerable<Renewal> renewals)
        {
            var clearOrders = false;
            foreach (var renewal in renewals)
            {
                try
                {
                    log.Warning($"Revoke renewal {renewal.LastFriendlyName}");
                    var orders = dueDate.CurrentOrders(renewal);
                    Task<AcmeClient>? accountClient = null;
                    var result = new RenewResult()
                    {
                        OrderResults = []
                    };
                    foreach (var order in orders.Where(x => !x.Revoked))
                    {
                        try
                        {
                            var cache = cacheService.PreviousInfo(renewal, order.Key)
                                ?? throw new InvalidOperationException("Certificate not found in cache.");
                            accountClient ??= clientManager.GetClient(RunLevel.Unattended, renewal.Account);
                            var client = await accountClient;
                            var certificate = cache.Leaf.GetEncoded();
                            clearOrders = true;
                            if (!await client.RevokeCertificate(certificate))
                            {
                                throw new InvalidOperationException("The server did not confirm revocation.");
                            }
                            result.OrderResults.Add(new OrderResult(order.Key) { Revoked = true });
                        }
                        catch (Exception ex)
                        {
                            result.Success = false;
                            result.OrderResults.Add(new OrderResult(order.Key).AddErrorMessage($"Error revoking ({ex.Message})"));
                            exceptionHandler.HandleException(ex, $"Error revoking order {order.Key} for renewal {renewal.Id}");
                        }
                    }

                    if (result.OrderResults.Count == 0)
                    {
                        continue;
                    }
                    // Make sure private keys are not reused after this
                    cacheService.Revoke(renewal);
                    await renewalStore.Save(renewal, result);
                }
                catch (Exception ex)
                {
                    exceptionHandler.HandleException(ex);
                }
            }

            // A request can reach the server even if the response is lost.
            if (clearOrders)
            {
                orderManager.ClearCache();
            }
        }

        /// <summary>
        /// Shared code for command line and renewal manager
        /// </summary>
        /// <param name="renewals"></param>
        /// <returns></returns>
        public async Task CancelRenewals(IEnumerable<Renewal> renewals)
        {
            foreach (var renewal in renewals)
            {
                log.Warning($"Cancelling renewal {renewal.LastFriendlyName}");
                try
                {
                    await renewalStore.Cancel(renewal);
                    cacheService.Delete(renewal);
                    await notification.NotifyCancel(renewal);
                }
                catch (Exception ex)
                {
                    exceptionHandler.HandleException(ex);
                }
            }
        }
    }
}
