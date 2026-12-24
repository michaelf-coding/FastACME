// Modified by the FastACME project from simple-acme.
using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients.Acme
{
    /// <summary>
    /// The OrderManager makes sure that we don't hit rate limits
    /// </summary>
    internal class OrderManager(ILogService log, ISettings settings, ProtectedStringFactory psFactory)
    {
        private readonly DirectoryInfo _orderPath = settings.Valid ?
                new DirectoryInfo(Path.Combine(settings.Client.ConfigurationPath, "Orders")) :
                new DirectoryInfo(Directory.GetCurrentDirectory());
        private const string _orderFileExtension = "order.json";
        private const string _orderKeyExtension = "order.keys";

        /// <summary>
        /// To check if it's possible to reuse a previously retrieved
        /// certificate we create a hash of its key properties and included
        /// that hash in the file name. If we get the same hash on a 
        /// subsequent run, it means it's safe to reuse (no relevant changes).
        /// </summary>
        /// <param name="renewal"></param>
        /// <param name="target"></param>
        /// <returns></returns>
        private static string CacheKey(Order order, OrderParameters orderParameters, string accountId, bool replaceCertificate)
        {
            // Check if we can reuse a cached order based on currently
            // active set of parameters and shape of 
            // the target.
            var cacheKeyBuilder = new StringBuilder();
            cacheKeyBuilder.Append(accountId);
            cacheKeyBuilder.Append(orderParameters.Profile);
            cacheKeyBuilder.Append(order.Target.CommonName);
            cacheKeyBuilder.Append(string.Join(',', order.Target.GetIdentifiers().OrderBy(x => x).Select(x => x.Value)));
            _ = order.Target.UserCsrBytes != null ?
                cacheKeyBuilder.Append(Convert.ToBase64String(order.Target.UserCsrBytes.ToArray())) :
                cacheKeyBuilder.Append('-');
            _ = order.Renewal.CsrPluginOptions != null ?
                cacheKeyBuilder.Append(JsonSerializer.Serialize(order.Renewal.CsrPluginOptions, WacsJson.Insensitive.CsrPluginOptions)) :
                cacheKeyBuilder.Append('-');
            cacheKeyBuilder.Append(order.KeyPath);
            // A replacement may itself be interrupted and resumed. Keep it separate
            // from the original issuance without deactivating valid authorizations.
            if (replaceCertificate && orderParameters.Replaces != null)
            {
                cacheKeyBuilder.Append("|replaces:").Append(orderParameters.Replaces.Thumbprint);
            }
            return cacheKeyBuilder.ToString().SHA1();
        }

        /// <summary>
        /// Get a previously cached order or if its too old, create a new one
        /// </summary>
        /// <param name="renewal"></param>
        /// <param name="target"></param>
        /// <returns></returns>
        public async Task<AcmeOrderDetails?> GetOrCreate(Order order, AcmeClient client, ICertificateInfo? replaces, RunLevel runLevel, bool replaceCertificate = false)
        {
            var orderParameters = CreateParameters(client);
            orderParameters.Replaces = replaces;

            var cacheKey = CacheKey(order, orderParameters, client.Account.Details.Kid, replaceCertificate);
            if (settings.Cache.ReuseDays > 0)
            {
                // Above conditional not only prevents us from reading a cached
                // order from disk, but also prevent the "KeyPath" property from
                // being set in the first place, which in turn prevents the
                // CsrPlugin from caching the private key on disk.
                if (string.IsNullOrWhiteSpace(order.KeyPath))
                {
                    order.KeyPath = Path.Combine(_orderPath.FullName, $"{cacheKey}.{_orderKeyExtension}");
                }
                var orderDetails = await GetFromCache(cacheKey, client, runLevel);
                if (orderDetails != null)
                {
                    if (HasUsableKey(order, orderDetails))
                    {
                        log.Warning("Using cache. To force a new order within {days} days, run with --{switch}. Beware that you might run into rate limits.", 
                            settings.Cache.ReuseDays, 
                            nameof(MainArguments.NoCache).ToLowerInvariant());
                        return orderDetails;
                    }
                    log.Debug("Discarding cached order without a usable private key.");
                    DeleteFromCache(cacheKey);
                }
            }
            return await CreateOrder(cacheKey, client, orderParameters, order.Target);
        }

        // The CSR of an external key is not known here, so only orders that
        // still wait for one can be continued.
        private bool HasUsableKey(Order order, AcmeOrderDetails orderDetails)
        {
            // A user-supplied request comes with its own key and is part of the
            // cache key, so the cached order can only belong to the same request.
            if (order.Target.UserCsrBytes != null)
            {
                return true;
            }
            var ready = orderDetails.Payload.Status == AcmeClient.OrderReady;
            if (order.Renewal.CsrPluginOptions?.ExternalKey == true)
            {
                return ready;
            }
            var key = new FileInfo(order.KeyPath!);
            return key.Exists && FileTrust.Accept(key, settings, log) && (ready || MatchesRequest(order));
        }

        // Finalized orders already have a CSR. A key at the expected path
        // might have been replaced since submission, or may be unreadable.
        private bool MatchesRequest(Order order)
        {
            try
            {
                var key = psFactory.Parse(File.ReadAllText(order.KeyPath!));
                if (key.Error || key.Value == null) { return false; }
                var pair = PemService.ParsePem<AsymmetricCipherKeyPair>(key.Value);
                var request = new FileInfo(CacheService.CsrPath(settings, order));
                if (request.Exists && !FileTrust.Accept(request, settings, log)) { return false; }
                var csr = PemService.ParsePem<Pkcs10CertificationRequest>(File.ReadAllText(request.FullName));
                return pair != null && csr != null && pair.Public.Equals(csr.GetPublicKey());
            }
            catch (Exception ex)
            {
                log.Warning(ex, "Unable to match the cached order key to its request.");
                return false;
            }
        }

        /// <summary>
        /// Create order parameters object to select order specific settings
        /// </summary>
        /// <param name="client"></param>
        /// <returns></returns>
        private OrderParameters CreateParameters(AcmeClient client)
        {
            var orderParameters = new OrderParameters();
            if (settings.Order.DefaultValidDays > 0)
            {
                // Determine notAfter value (unsupported by Let's
                // Encrypt at this time, but should work at Sectigo
                // and possibly others

                // Certificates use UTC 
                var utcNow = DateTime.UtcNow;

                // We don't want milliseconds/ticks
                var nowRound = new DateTime(utcNow.Year, utcNow.Month, utcNow.Day, utcNow.Hour, 0, 0, utcNow.Kind);

                // Compute date to ask for
                orderParameters.NotAfter = nowRound.AddDays(settings.Order.DefaultValidDays.Value);
            }

            // Choose certificate profile to use
            var profile = settings.Acme.CertificateProfile;
            if (!string.IsNullOrWhiteSpace(profile))
            {
                if (!(client.Directory.Meta?.Profiles?.ContainsKey(profile) ?? false))
                {
                    if (client.Directory.Meta?.Profiles?.Count > 0)
                    {
                        log.Error("Certificate profile {profile} not supported by the server (valid values: {profiles})", profile, client.Directory.Meta.Profiles.Keys);
                    }
                    else
                    {
                        log.Error("Certificate profile {profile} not applied, profiles are not supported by the server", profile);
                    }
                }
                else
                {
                    orderParameters.Profile = profile;
                    log.Debug("Selected certificate profile {profile}", profile);
                }
            }

            return orderParameters;
        }

        /// <summary>
        /// Delete all relevant files from the order cache
        /// </summary>
        /// <param name="cacheKey"></param>
        private void DeleteFromCache(string cacheKey)
        {
            DeleteFile($"{cacheKey}.{_orderFileExtension}");
            DeleteFile($"{cacheKey}.{_orderKeyExtension}");
        }

        /// <summary>
        /// Delete a file from the order cache
        /// </summary>
        /// <param name="path"></param>
        private void DeleteFile(string path)
        {
            var fileInfo = new FileInfo(Path.Combine(_orderPath.FullName, path));
            if (fileInfo.Exists)
            {
                fileInfo.Delete();
                log.Debug("Deleted {fileInfo}", fileInfo.FullName);
            }
        }

        /// <summary>
        /// Get order from the cache
        /// </summary>
        /// <param name="cacheKey"></param>
        /// <param name="runLevel"></param>
        /// <returns></returns>
        private async Task<AcmeOrderDetails?> GetFromCache(string cacheKey, AcmeClient client, RunLevel runLevel)
        {
            var existingOrder = FindRecentOrder(cacheKey);
            if (existingOrder == null)
            {
                log.Verbose("No existing order found");
                return null;
            }

            if (runLevel.HasFlag(RunLevel.NoCache))
            {
                // Delete previously cached order
                // and previously cached key as well
                // to ensure that it won't be used
                log.Warning("Cached order available but not used with --{switch} option.",
                    nameof(MainArguments.NoCache).ToLowerInvariant());
                if (existingOrder.Payload.Authorizations != null)
                {
                    foreach (var auth in existingOrder.Payload.Authorizations)
                    {
                        try
                        {
                            log.Debug("Deactivating pre-existing authorization");
                            await client.DeactivateAuthorization(auth);
                        }
                        catch (Exception ex)
                        {
                            log.Warning(ex, "Error deactivating pre-existing authorization");
                        }
                    }
                }

                DeleteFromCache(cacheKey);
                return null;
            }

            try
            {
                log.Debug("Refreshing cached order");
                existingOrder = await RefreshOrder(existingOrder, client);
            }
            catch (Exception ex)
            {
                log.Warning(ex, "Unable to refresh cached order");
                DeleteFromCache(cacheKey);
                return null;
            }

            var payload = existingOrder.Payload;
            if (payload.Status is not (AcmeClient.OrderValid or AcmeClient.OrderReady or AcmeClient.OrderProcessing) ||
                Expired(payload.Expires) || Expired(payload.NotAfter))
            {
                log.Debug("Discarding expired or unusable order with status {status}", payload.Status);
                DeleteFromCache(cacheKey);
                return null;
            }

            return existingOrder;
        }

        private static bool Expired(string? value) =>
            DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var expiry) &&
            expiry <= DateTimeOffset.UtcNow;

        /// <summary>
        /// Update order details from the server
        /// </summary>
        /// <param name="order"></param>
        /// <returns></returns>
        private async Task<AcmeOrderDetails> RefreshOrder(AcmeOrderDetails order, AcmeClient client)
        {
            log.Debug("Refreshing order...");
            if (order.OrderUrl == null) 
            {
                throw new InvalidOperationException("Missing order url");
            }
            var update = await client.GetOrderDetails(order.OrderUrl);
            order.Payload = update.Payload;
            return order;
        }

        /// <summary>
        /// Create new order at the server
        /// </summary>
        /// <param name="cacheKey"></param>
        /// <param name="csrPlugin"></param>
        /// <param name="privateKeyFile"></param>
        /// <param name="target"></param>
        /// <returns></returns>
        private async Task<AcmeOrderDetails?> CreateOrder(string cacheKey, AcmeClient client, OrderParameters orderParameters, Target target)
        {
            try
            {
                // Determine final shape of the certificate
                var identifiers = target.GetIdentifiers();

                // Create the order
                var order = default(AcmeOrderDetails?);
                try
                {
                    order = await client.CreateOrder(identifiers, orderParameters);
                }
                catch (AcmeProtocolException ex)
                {
                    if (orderParameters.Replaces != null)
                    {
                        if (ex.ProblemType == ProblemType.AlreadyReplaced || 
                            ex.ProblemType == ProblemType.Conflict)
                        {
                            log.Warning(ex, "This order has already been replaced. You may use the Renewal Manager to check for previous errors or duplicates.");
                        }
                        else
                        {
                            log.Warning(ex, "This order failed, possibly due to the server not properly processing information about the previous certificate.");
                        }
                        log.Information("Retrying without providing the server with replacement info...");
                        orderParameters.Replaces = null;
                        order = await client.CreateOrder(identifiers, orderParameters);
                    }
                    else
                    {
                        throw;
                    }
                }

                if (order.Payload.Error != default)
                {
                    log.Error("Failed to create order {url}: {detail}", order.OrderUrl, order.Payload.Error.Detail);
                    return null;
                }
                
                log.Verbose("Order {url} created", order.OrderUrl);
                await SaveOrder(order, cacheKey);
                return order;
            } 
            catch (AcmeProtocolException ex)
            {
                log.Error($"Failed to create order: {ex.ProblemDetail ?? ex.Message}");
            }
            catch (Exception ex)
            {
                log.Error(ex, $"Failed to create order");
            }
            return null;
        }

        /// <summary>
        /// Check if we have a recent order that can be reused
        /// to prevent hitting rate limits
        /// </summary>
        /// <param name="identifiers"></param>
        /// <returns></returns>
        private AcmeOrderDetails? FindRecentOrder(string cacheKey)
        {
            DeleteStaleFiles();
            var fi = new FileInfo(Path.Combine(_orderPath.FullName, $"{cacheKey}.{_orderFileExtension}"));
            if (!fi.Exists || !IsValid(fi))
            {
                return null;
            }
            if (!FileTrust.Accept(fi, settings, log))
            {
                // Remove the files, so that the new order is not saved over them
                DeleteFromCache(cacheKey);
                return null;
            }
            try
            {
                var content = File.ReadAllText(fi.FullName);
                var order = JsonSerializer.Deserialize(content, AcmeClientJson.Insensitive.AcmeOrderDetails);
                return order;
            } 
            catch (Exception ex)
            {
                log.Warning(ex, "Unable to read order cache");
            }
            return null;
        }

        /// <summary>
        /// Delete files that are not valid anymore
        /// </summary>
        private void DeleteStaleFiles()
        {
            if (_orderPath.Exists)
            {
                var orders = new[] { 
                    $"*.{_orderFileExtension}",
                    $"*.{_orderKeyExtension}"
                }.SelectMany(_orderPath.EnumerateFiles);
                foreach (var order in orders)
                {
                    if (!IsValid(order))
                    {
                        try
                        {
                            order.Delete();
                        }
                        catch (Exception ex)
                        {
                            log.Debug("Unable to clean up order cache: {ex}", ex.Message);
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Test if a cached order file is still usable
        /// </summary>
        /// <returns></returns>
        private bool IsValid(FileInfo order) => order.LastWriteTimeUtc > DateTime.UtcNow.AddDays(-settings.Cache.ReuseDays);

        /// <summary>
        /// Save order to disk
        /// </summary>
        /// <param name="order"></param>
        internal async Task SaveOrder(AcmeOrderDetails order, string cacheKey)
        {
            try
            {
                if (settings.Cache.ReuseDays <= 0)
                {
                    return;
                }
                if (!_orderPath.Exists)
                {
                    _orderPath.Create();
                }
                var content = JsonSerializer.Serialize(order, AcmeClientJson.Default.AcmeOrderDetails);
                var path = Path.Combine(_orderPath.FullName, $"{cacheKey}.{_orderFileExtension}");
                await FileInfoExtensions.SafeWrite(path, content, ownerOnly: true);
            }
            catch (Exception ex)
            {
                log.Warning(ex, "Unable to write to order cache");
            }
        }

        /// <summary>
        /// Encrypt or decrypt the cached private keys
        /// </summary>
        public async Task Encrypt()
        {
            if (!Directory.Exists(_orderPath.FullName))
            {
                return;
            }
            foreach (var f in _orderPath.EnumerateFiles($"*.{_orderKeyExtension}"))
            {
                if (!FileTrust.Accept(f, settings, log))
                {
                    continue;
                }
                var x = psFactory.Parse(File.ReadAllText(f.FullName));
                log.Information("Rewriting {x}", f.Name);
                await f.SafeWrite(x.DiskValue(settings.Security.EncryptConfig), ownerOnly: true);
            }
        }

        /// <summary>
        /// Delete all orders from cache
        /// </summary>
        internal void ClearCache()
        {
            if (!Directory.Exists(_orderPath.FullName))
            {
                return;
            }
            var orders = _orderPath.EnumerateFiles($"*.{_orderFileExtension}")
                .Concat(_orderPath.EnumerateFiles($"*.{_orderKeyExtension}"));
            foreach (var f in orders)
            {
                f.Delete();
            }
        }
    }
}
