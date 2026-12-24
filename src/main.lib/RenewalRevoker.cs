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
                var result = new RenewResult
                {
                    Operation = RenewalOperation.Revocation,
                    OrderResults = []
                };
                try
                {
                    log.Warning($"Revoke renewal {renewal.LastFriendlyName}");
                    var orders = dueDate.CurrentOrders(renewal).Where(x => !x.Revoked).ToList();
                    if (orders.Count == 0)
                    {
                        continue;
                    }
                    await renewalStore.EnsureCanSave(renewal);
                    Task<AcmeClient>? accountClient = null;
                    var submitted = false;
                    foreach (var order in orders)
                    {
                        try
                        {
                            var deployed = DeploymentHistory.Current(renewal.History, order.Key)
                                ?? throw new InvalidOperationException("Cannot identify the last successfully deployed certificate.");
                            var cache = cacheService.PreviousInfo(renewal, order.Key)
                                ?? throw new InvalidOperationException($"Deployed certificate {deployed} was not found in the cache.");
                            if (!deployed.Equals(cache.Thumbprint, StringComparison.OrdinalIgnoreCase))
                            {
                                throw new InvalidOperationException(
                                    $"Cached certificate {cache.Thumbprint} differs from the last successful deployment {deployed}. Verify the installed certificate before retrying.");
                            }
                            accountClient ??= clientManager.GetClient(RunLevel.Unattended, renewal.Account);
                            var client = await accountClient;
                            var certificate = cache.Leaf.GetEncoded();
                            submitted = clearOrders = true;
                            if (!await client.RevokeCertificate(certificate))
                            {
                                throw new InvalidOperationException("The server did not confirm revocation.");
                            }
                            result.OrderResults.Add(new OrderResult(order.Key) { Revoked = true, Thumbprint = cache.Thumbprint });
                        }
                        catch (Exception ex)
                        {
                            result.Success = false;
                            result.OrderResults.Add(new OrderResult(order.Key).AddErrorMessage($"Error revoking ({ex.Message})"));
                            exceptionHandler.HandleException(ex, $"Error revoking order {order.Key} for renewal {renewal.Id}");
                        }
                    }

                    if (submitted)
                    {
                        // Failure to rotate a key must not discard a confirmed revocation.
                        try { cacheService.Revoke(renewal); }
                        catch (Exception ex) { exceptionHandler.HandleException(ex, $"Error clearing keys for renewal {renewal.Id}"); }
                    }
                    await renewalStore.Save(renewal, result);
                }
                catch (Exception ex)
                {
                    exceptionHandler.HandleException(ex);
                    foreach (var order in result.OrderResults.Where(o => o.Revoked == true))
                    {
                        log.Error("The authority confirmed revocation of {thumbprint} for renewal {id}, order {order}. Reconcile the local history before retrying.",
                            order.Thumbprint, renewal.Id, order.Name);
                    }
                    // A failed save invalidates the store snapshot and every pending selection.
                    break;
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
                    if (!await renewalStore.Cancel(renewal))
                    {
                        continue;
                    }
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
