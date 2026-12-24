// Modified by the FastACME project from simple-acme.
using ACMESharp;
using ACMESharp.Authorizations;
using ACMESharp.Crypto;
using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Org.BouncyCastle.Asn1.X509;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients.Acme
{
    /// <summary>
    /// Main class that talks to the ACME server
    /// </summary>
    internal class AcmeClient 
    {
        /// <summary>
        /// https://tools.ietf.org/html/rfc8555#section-7.1.6
        /// </summary>
        public const string OrderPending = "pending"; // new order
        public const string OrderReady = "ready"; // all authorizations done
        public const string OrderProcessing = "processing"; // busy issuing
        public const string OrderInvalid = "invalid"; // validation/order error
        public const string OrderValid = "valid"; // certificate issued

        public const string AuthorizationValid = "valid";
        public const string AuthorizationInvalid = "invalid";
        public const string AuthorizationPending = "pending";
        public const string AuthorizationProcessing = "processing";

        public const string ChallengeValid = "valid";

        private readonly ILogService _log;
        private readonly ISettings _settings;
        private readonly ChallengeProtocolClient _client;

        /// <summary>
        /// Which account is this client authorized for
        /// </summary>
        public Account Account { get; private set; }

        /// <summary>
        /// Service directory for this client
        /// </summary>
        public ServiceDirectory Directory => _client.Directory;

        public AcmeClient(
            HttpClient httpClient,
            ILogService log,
            IAcmeLogger acmeLogger,
            ISettings settings,
            ServiceDirectory directory,
            Account account)
        {
            _log = log;
            _settings = settings;
            httpClient.BaseAddress = settings.BaseUri;
            _client = new ChallengeProtocolClient(httpClient, acmeLogger, _settings.Acme.PostAsGet)
            {
                Directory = directory,
                Signer = account.Signer.JwsTool(),
                Account = account.Details
            };
            Account = account;
        }

        /// <summary>
        /// Create a new order
        /// </summary>
        /// <param name="identifiers"></param>
        /// <returns></returns>
        /// <exception cref="NotImplementedException"></exception>
        internal async Task<AcmeOrderDetails> CreateOrder(IEnumerable<Identifier> identifiers, OrderParameters parameters)
        {
            _log.Verbose("Creating order for identifiers: {identifiers} (notAfter: {notAfter}, previous: {previous}, profile: {profile})",
                identifiers.Select(x => x.Value),
                parameters.NotAfter,
                parameters.Replaces?.Thumbprint ?? "[none]",
                parameters.Profile ?? "[default]");

            var acmeIdentifiers = identifiers.Select(i => new AcmeIdentifier()
            {
                Type = i.Type switch
                {
                    IdentifierType.DnsName => "dns", // rfc8555
                    IdentifierType.IpAddress => "ip", // rfc8738
                    _ => throw new NotImplementedException($"Identifier {i.Type} is not supported")
                },
                Value = i switch
                {
                    DnsIdentifier dns => dns.Host.Punycode,
                    _ => i.Value
                }
            });
            // Only include the "replaces" field on the order
            // when the server indicates that it supports ARI.
            var replaces = default(string?);
            if (_client.Directory.RenewalInfo != null && parameters.Replaces != null)
            {
                replaces = CertificateId(parameters.Replaces);
                if (replaces == null)
                {
                    _log.Debug("Certificate {thumbprint} has no authority key identifier, order will not refer to it", parameters.Replaces.Thumbprint);
                }
            }
            return await _client.Retry(() => _client.CreateOrderAsync(acmeIdentifiers, replaces, notAfter: parameters.NotAfter, profile: parameters.Profile), _log);
        }

        /// <summary>
        /// Get authorization details
        /// </summary>
        /// <param name="url"></param>
        /// <returns></returns>
        internal async Task<AcmeAuthorization> GetAuthorizationDetails(string url) =>
            await _client.Retry(() => _client.GetAuthorizationDetailsAsync(url), _log);

        /// <summary>
        /// Decode the challenge
        /// </summary>
        /// <param name="auth"></param>
        /// <param name="challenge"></param>
        /// <returns></returns>
        /// <exception cref="NotSupportedException"></exception>
        internal async Task<IChallengeValidationDetails> DecodeChallengeValidation(AuthorizationContext context, AcmeChallenge challenge)
        {
            if (challenge.Type == null)
            {
                throw new NotSupportedException("Missing challenge type");
            }
            if (challenge.Type == Constants.DnsPersist01ChallengeType)
            {
                // The properties of this challenge depend on the revision of the
                // specification, so they are taken from the original response.
                var body = await Download(context.Uri);
                return DnsPersistChallenge.Parse(Encoding.UTF8.GetString(body), challenge.Url, _client.Directory.Meta, _client.Account, _client.Signer);
            }
            return DecodeChallengeValidation(context.Authorization, challenge);
        }

        /// <summary>
        /// Decode a challenge that is based on a token
        /// </summary>
        /// <param name="auth"></param>
        /// <param name="challenge"></param>
        /// <returns></returns>
        /// <exception cref="NotSupportedException"></exception>
        internal IChallengeValidationDetails DecodeChallengeValidation(AcmeAuthorization auth, AcmeChallenge challenge)
        {
            if (challenge.Type == null)
            {
                throw new NotSupportedException("Missing challenge type");
            }
            EnsureValidTokens(auth, challenge.Type);
            return AuthorizationDecoder.DecodeChallengeValidation(auth, challenge.Type, _client.Signer, null, null);
        }

        /// <summary>
        /// RFC 8555 section 8 restricts challenge tokens to the base64url alphabet.
        /// Anything else is rejected before the challenge is handed to a validation plugin.
        /// </summary>
        /// <param name="auth"></param>
        /// <param name="challengeType"></param>
        /// <exception cref="InvalidOperationException"></exception>
        internal static void EnsureValidTokens(AcmeAuthorization auth, string challengeType)
        {
            if (challengeType == DnsPersist01ChallengeValidationDetails.DnsPersist01ChallengeType)
            {
                // This challenge type does not use a token
                return;
            }
            var challenges = auth.Challenges?.Where(c => c.Type == challengeType) ?? [];
            if (challenges.Any(c => !ExternalValue.IsAcmeToken(c.Token)))
            {
                throw new InvalidOperationException($"The ACME server provided an invalid token for the {challengeType} challenge");
            }
        }

        /// <summary>
        /// Answer the challenge
        /// </summary>
        /// <param name="challenge"></param>
        /// <param name="payload"></param>
        /// <returns></returns>
        /// <exception cref="NotSupportedException"></exception>
        internal async Task<AcmeChallenge> AnswerChallenge(AuthorizationContext auth, AcmeChallenge challenge, string? payload = null)
        {
            // Have to loop to wait for server to stop being pending
            if (challenge.Url == null)
            {
                throw new NotSupportedException("Missing challenge url");
            }
            await _client.Retry(() => payload == null ?
                _client.AnswerChallengeAsync(challenge.Url) :
                _client.AnswerChallengeAsync(challenge.Url, payload), _log);
            var tries = 1;
            do
            {
                await Task.Delay(_settings.Acme.RetryInterval * 1000);
                _log.Debug("Refreshing authorization (try {tries}/{count})", tries, _settings.Acme.RetryCount);
                var updatedAuth = await _client.Retry(() => _client.GetAuthorizationDetailsAsync(auth.Uri), _log);
                if (updatedAuth != null)
                {
                    auth.Authorization = updatedAuth;
                    var updatedChallenge = updatedAuth?.Challenges?.FirstOrDefault(c => c.Url == challenge.Url);
                    if (updatedChallenge != null && challenge.Url != null)
                    {
                        challenge = updatedChallenge;
                    }
                }
                tries += 1;
                if (tries > _settings.Acme.RetryCount)
                {
                    break;
                }
            } 
            while (challenge.Status == AuthorizationPending || challenge.Status == AuthorizationProcessing);
            return challenge;
        }

        /// <summary>
        /// Get order status
        /// </summary>
        /// <param name="url"></param>
        /// <returns></returns>
        internal async Task<AcmeOrderDetails> GetOrderDetails(string url)
            => await _client.Retry(() => _client.GetOrderDetailsAsync(url), _log);

        /// <summary>
        /// Refresh the order while it remains in a transient state.
        /// </summary>
        private async Task<AcmeOrder> WaitWhileOrderStatus(string url, AcmeOrder order, string initial, string expected)
        {
            for (var attempt = 1; attempt <= _settings.Acme.RetryCount; attempt++)
            {
                _log.Debug("Waiting for order to get {expected} ({tries}/{count})", expected, attempt, _settings.Acme.RetryCount);
                await Task.Delay(_settings.Acme.RetryInterval * 1000);
                var acmeOrderDetails = await GetOrderDetails(url);
                order = acmeOrderDetails.Payload;
                if (order.Status != initial)
                {
                    // Status changed to something other than the initial state, so we can stop waiting.
                    break;
                }
            }
            return order;
        }

        /// <summary>
        /// Deactive the authorization (in case of failure)
        /// </summary>
        /// <param name="url"></param>
        /// <returns></returns>
        internal async Task DeactivateAuthorization(string url) => 
            await _client.Retry(() => _client.DeactivateAuthorizationAsync(url), _log);

        /// <summary>
        /// Deactivate an account
        /// </summary>
        /// <param name="url"></param>
        /// <returns></returns>
        internal async Task<AccountDetails> DeactivateAccount() =>
            await _client.Retry(() => _client.DeactivateAccountAsync(), _log);

        /// <summary>
        /// Finalize an authorized order as described in RFC 8555 section 7.4.
        /// </summary>
        /// <param name="details"></param>
        /// <param name="csr"></param>
        /// <returns></returns>
        internal async Task<AcmeOrderDetails> SubmitCsr(AcmeOrderDetails details, byte[] csr)
        {
            var url = details.OrderUrl ?? throw new InvalidOperationException("Missing order URL");

            // The authorizations are complete. Some servers need another order
            // refresh before they are ready to accept the CSR.
            if (details.Payload.Status == OrderPending && string.IsNullOrEmpty(details.Payload.Finalize))
            {
                details.Payload = await WaitWhileOrderStatus(url, details.Payload, initial: OrderPending, expected: OrderReady);
            }
            if (details.Payload.Status == OrderReady ||
                (details.Payload.Status == OrderPending && !string.IsNullOrEmpty(details.Payload.Finalize)))
            {
                try
                {
                    details.Payload = await FinalizeOrder(details, csr);
                }
                catch (AcmeProtocolException ex) when (ex.ProblemType == ProblemType.OrderNotReady)
                {
                    details.Payload = (await GetOrderDetails(url)).Payload;
                    if (details.Payload.Status == OrderPending)
                    {
                        details.Payload = await WaitWhileOrderStatus(url, details.Payload, initial: OrderPending, expected: OrderReady);
                    }
                    if (details.Payload.Status == OrderReady)
                    {
                        details.Payload = await FinalizeOrder(details, csr);
                    }
                }
            }

            // A processing order already has a CSR. Only poll it.
            if (details.Payload.Status == OrderProcessing)
            {
                details.Payload = await WaitWhileOrderStatus(url, details.Payload, initial: OrderProcessing, expected: OrderValid);
            }
            return details;
        }

        /// <summary>
        /// Submit the CSR using the order's finalization endpoint.
        /// </summary>
        private async Task<AcmeOrder> FinalizeOrder(AcmeOrderDetails details, byte[] csr)
        {
            _log.Verbose("Submitting CSR");
            var newDetails = await _client.Retry(() => _client.FinalizeOrderAsync(details, csr), _log);
            return newDetails.Payload;
        }

        /// <summary>
        /// Get certificate details
        /// </summary>
        /// <param name="order"></param>
        /// <returns></returns>
        internal async Task<AcmeCertificate> GetCertificate(AcmeOrderDetails order) => 
            await _client.Retry(() => _client.GetOrderCertificateExAsync(order), _log);

        /// <summary>
        /// Download certificate bytes
        /// </summary>
        /// <param name="url"></param>
        /// <returns></returns>
        internal Task<byte[]> GetCertificate(string url) => Download(url);

        /// <summary>
        /// Get the original response for a resource
        /// </summary>
        /// <param name="url"></param>
        /// <returns></returns>
        private async Task<byte[]> Download(string url)
        {
            return await _client.Retry(async () => {
                var response = await _client.GetAsync(url);
                return await response.Content.ReadAsByteArrayAsync();
            }, _log);
        }

        /// <summary>
        /// Revoke a certificate
        /// </summary>
        /// <param name="crt"></param>
        /// <returns></returns>
        internal async Task<bool> RevokeCertificate(byte[] crt) => 
            await _client.Retry(() => _client.RevokeCertificateAsync(crt, RevokeReason.Unspecified), _log);

        /// <summary>
        /// Get renewal info for a certificate
        /// </summary>
        /// <param name="crt"></param>
        /// <returns></returns>
        internal async Task<AcmeRenewalInfo?> GetRenewalInfo(ICertificateInfo certificate)
        {
            // Try to get renewalInfo from the server
            if (string.IsNullOrWhiteSpace(_client.Directory.RenewalInfo))
            {
                return null;
            }
            var certificateId = CertificateId(certificate);
            if (certificateId == null)
            {
                _log.Debug("Certificate {thumbprint} has no authority key identifier, renewal information is not available", certificate.Thumbprint);
                return null;
            }
            return await _client.Retry(() => _client.GetRenewalInfo(certificateId), _log);
        }

        /// <summary>
        /// Certificate identifier for ARI requests (RFC 9773), which requires
        /// the certificate to have an authority key identifier. That is
        /// optional for Merkle Tree Certificates.
        /// </summary>
        /// <param name="certificate"></param>
        /// <returns></returns>
        internal static string? CertificateId(ICertificateInfo certificate)
        {
            var serialBytes = certificate.Leaf.SerialNumber.ToByteArray();
            var extension = certificate.Leaf.GetExtensionValue(X509Extensions.AuthorityKeyIdentifier);
            var keyAuthBytes = extension == null ? null :
                AuthorityKeyIdentifier.GetInstance(extension.GetOctets()).KeyIdentifier?.GetOctets();
            if (keyAuthBytes == null)
            {
                return null;
            }
            var serial = Base64Tool.UrlEncode([.. serialBytes]);
            var keyauth = Base64Tool.UrlEncode([.. keyAuthBytes]);
            return $"{keyauth}.{serial}";
        }

        /// <summary>
        /// Update contacts
        /// </summary>
        /// <param name="contacts"></param>
        /// <returns></returns>
        internal async Task<AccountDetails> UpdateAccountAsync(string[]? contacts) =>
            await _client.Retry(() => _client.UpdateAccountAsync(contacts), _log);
    }
}
