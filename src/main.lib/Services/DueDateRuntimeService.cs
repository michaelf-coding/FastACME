// Modified by the FastACME project from simple-acme.
using ACMESharp.Protocol.Resources;
using Org.BouncyCastle.X509;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using System;

namespace PKISharp.WACS.Services
{
    public class DueDateRuntimeService(
        ISettings settings,
        ILogService logService,
        IInputService input)
    {
        /// <summary>
        /// Default for RenewalMinimumValidDays, and the
        /// largest part of the lifetime that it may cover
        /// </summary>
        private const double DefaultMinimumValidDays = 7;
        private const double DefaultMinimumValidShare = 0.3;

        /// <summary>
        /// Test if the order should run based on static or dynamic information
        /// </summary>
        /// <param name="order"></param>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        public bool ShouldRun(OrderContext order)
        {
            order.ReplaceCertificate = false;
            var previous = order.CachedCertificate;
            if (previous == null)
            {
                return true;
            }

            var previousCert = previous.Leaf;
            logService.Verbose("{name}: previous thumbprint {thumbprint}", order.OrderFriendlyName, previous.Thumbprint);
            logService.Verbose("{name}: previous expires {thumbprint}", order.OrderFriendlyName, input.FormatDate(previousCert.NotAfter));

            if (DeploymentHistory.WasRevoked(order.Renewal.History, previous.Thumbprint))
            {
                order.ReplaceCertificate = true;
                return true;
            }

            // A cached leaf may be a pending retry, or match a target that has
            // returned since another leaf was deployed. Installation is required
            // in either case, independently of whether the leaf needs replacing.
            var current = DeploymentHistory.Current(order.Renewal.History, order.OrderCacheKey);
            var installed = string.Equals(current, previous.Thumbprint, StringComparison.OrdinalIgnoreCase);
            if (!installed)
            {
                logService.Verbose("{name}: cached certificate is not the current deployment", order.OrderFriendlyName);
            }

            var range = ComputeDueDate(previousCert, order.RenewalInfo);
            if (range.Source?.Contains("ri") ?? false)
            {
                logService.Verbose("Using server side renewal schedule");
                if (!string.IsNullOrWhiteSpace(order.RenewalInfo?.ExplanationUrl)) 
                {
                    logService.Warning("Schedule modified due to incident: {url}", order.RenewalInfo?.ExplanationUrl);
                }
            } 
            else
            {
                logService.Verbose("Using client side renewal schedule");
            }

            // Keep the result of the single randomized scheduling decision for both caches.
            order.ReplaceCertificate = ShouldRunCommon(range, order.OrderFriendlyName);
            return !installed || order.ReplaceCertificate;
        }

        /// <summary>
        /// Get renewal date range based on a certificate
        /// </summary>
        /// <param name="certificate"></param>
        /// <returns></returns>
        public DueDate ComputeDueDate(X509Certificate certificate, AcmeRenewalInfo? renewalInfo) => 
            ComputeDueDate(certificate.NotBefore, certificate.NotAfter, renewalInfo);

        /// <summary>
        /// Get renewal date range based on a certificate
        /// </summary>
        /// <param name="certificate"></param>
        /// <returns></returns>
        public DueDate ComputeDueDate(DueDate input) => ComputeDueDate(input.Start, input.End, null);


        /// <summary>
        /// Get renewal date range based on a static input
        /// </summary>
        /// <param name="certificate"></param>
        /// <returns></returns>
        public DueDate ComputeDueDate(DateTime validFrom, DateTime validUntil, AcmeRenewalInfo? renewalInfo = null)
        {
            validFrom = Utc(validFrom);
            validUntil = Utc(validUntil);
            // Explicit offsets deserialize to local DateTimes. Compare the same
            // instants when validating the window and applying both boundaries.
            var serverStart = renewalInfo?.SuggestedWindow?.Start?.ToUniversalTime();
            var serverEnd = renewalInfo?.SuggestedWindow?.End?.ToUniversalTime();
            if (settings.ScheduledTask.RenewalDisableServerSchedule ||
                serverStart == null || serverEnd == null || serverStart >= serverEnd)
            {
                serverStart = serverEnd = null;
            }

            // Basic rule for End: NotAfter - RenewalMinimumValidDays. The default is limited
            // to a part of the lifetime, because a certificate that is valid for a week or
            // less would otherwise be due from the moment that it is issued.
            var minValidDays = settings.ScheduledTask.RenewalMinimumValidDays is int configuredDays ?
                Math.Max(configuredDays, 0) :
                Math.Min(DefaultMinimumValidDays, (validUntil - validFrom).TotalDays * DefaultMinimumValidShare);
            var end = validUntil.AddDays(-1 * minValidDays);
            var endSource = "mv";

            // Guard rail #1: Classic RenewalDays should be taken into account as well
            if (settings.ScheduledTask.RenewalDays != null)
            {
                var endDays = validFrom.AddDays(settings.ScheduledTask.RenewalDays.Value);
                if (endDays < end)
                {
                    end = endDays;
                    endSource = "rd";
                }
            }

            // Guard rail #2: Percentage of lifetime should be taken into account as well
            if (settings.ScheduledTask.RenewalPercentage != null)
            {
                var renewalPercentage = Math.Max(1, settings.ScheduledTask.RenewalPercentage.Value);
                renewalPercentage = Math.Min(renewalPercentage, 100);
                var endPercentage = validFrom.AddDays((validUntil - validFrom).TotalDays * renewalPercentage / 100);
                if (endPercentage < end)
                {
                    end = endPercentage;
                    endSource = "rp";
                }
            }   

            // Guard rail #3: server might feel the renewal should happen even earlier,
            // for example during a security incident.
            if (serverEnd < end)
            {
                end = serverEnd.Value;
                endSource = "ri";
            }

            // Basic rule for start: End - RenewalDaysRange
            var range = settings.ScheduledTask.RenewalDaysRange ?? 0;
            var start = end.AddDays(range * -1);
            var startSource = "rd";

            // Guard rail #3: server might feel the renewal should happen even earlier,
            // for example during a security incident.
            if (serverStart < start)
            {
                start = serverStart.Value;
                startSource = "ri";
            }

            // Guard rail #4: start should not be after end.
            if (start > end)
            {
                start = end;
                startSource = endSource;
            }

            // Store dates and their sources
            return new DueDate() { 
                Start = start, 
                End = end, 
                Source = $"{startSource}-{endSource}" 
            };
        }

        // Certificate dates and unqualified legacy history dates represent UTC.
        internal static DateTime Utc(DateTime date) => date.Kind == DateTimeKind.Unspecified
            ? DateTime.SpecifyKind(date, DateTimeKind.Utc)
            : date.ToUniversalTime();

        /// <summary>
        /// Common trigger of renewal between start and end 
        /// </summary>
        /// <param name="earliestDueDate"></param>
        /// <param name="latestDueDate"></param>
        /// <param name="orderName"></param>
        /// <returns></returns>
        private bool ShouldRunCommon(DueDate dueDate, string orderName)
        {
            var now = DateTime.UtcNow;
            var latestDueDate = dueDate.End;
            var earliestDueDate = dueDate.Start;
            logService.Verbose("{name}: latest due date {latestDueDate}", orderName, input.FormatDate(latestDueDate));
            logService.Verbose("{name}: earliest due date {earliestDueDate}", orderName, input.FormatDate(earliestDueDate));

            if (earliestDueDate > now)
            {
                // No due yet
                return false;
            }

            // Over n days (so typically n runs) the chance of renewing the order
            // grows proportionally. For example in a 5 day range, the chances of
            // renewing on each day are: 0.2 (1/5), 0.25 (1/4), 0.33 (1/3), 0.5 (1/2)
            // and 1 (1/1). That works out in such a way that a priory the chance
            // of running on each day is the same.

            // How many days are romaining within this range?
            var daysLeft = (latestDueDate - now).TotalDays;
            if (daysLeft <= 1)
            {
                logService.Verbose("{name}: less than a day left", orderName);
                return true;
            }
            if (Random.Shared.NextDouble() < (1 / daysLeft))
            {
                logService.Verbose("{name}: randomly selected", orderName);
                return true;
            }
            return false;
        }
    }
}
