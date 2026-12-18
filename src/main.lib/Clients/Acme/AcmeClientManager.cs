// Modified by the FastACME project from simple-acme.
using ACMESharp;
using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients.Acme
{
    [JsonSerializable(typeof(AccountSigner))]
    [JsonSerializable(typeof(AccountDetails))]
    [JsonSerializable(typeof(ServiceDirectory))]
    [JsonSerializable(typeof(AcmeOrderDetails))]
    internal partial class AcmeClientJson : JsonSerializerContext
    {
        public static AcmeClientJson Insensitive { get; } = new AcmeClientJson(new JsonSerializerOptions() { PropertyNameCaseInsensitive = true });
    }

    /// <summary>
    /// Main class that talks to the ACME server
    /// </summary>
    internal class AcmeClientManager(
        IInputService inputService,
        ArgumentsParser arguments,
        ILogService log,
        IAcmeLogger acmeLogger,
        ISettings settings,
        AccountManager accountManager,
        IProxyService proxy,
        AcmeCredentialReader acmeCredentials)
    {

        private AcmeProtocolClient? _anonymousClient;
        private readonly Dictionary<string, AcmeClient> _authorizedClients = [];

        /// <summary>
        /// Load the directory and create AcmeProtocolClient that we will use
        /// to setup new accounts using anonymous context (or EAB)
        /// </summary>
        /// <returns></returns>
        private async Task<AcmeProtocolClient> CreateAnonymousClient()
        {
            var httpClient = await GetAcmeHttpClient();
            httpClient.BaseAddress = settings.BaseUri;
            log.Verbose("Constructing ACME protocol client...");
            var client = new AcmeProtocolClient(httpClient, acmeLogger, usePostAsGet: settings.Acme.PostAsGet);
            client.Directory = await EnsureServiceDirectory(client);
            return client;
        }

        /// <summary>
        /// Get server metadata
        /// </summary>
        /// <returns></returns>
        internal async Task<DirectoryMeta?> GetMetaData()
        {
            // Create anonymous client if we need it
            _anonymousClient ??= await CreateAnonymousClient();
            return _anonymousClient.Directory.Meta;
        }

        /// <summary>
        /// Load the real client that will be used for validation etc.
        /// </summary>
        /// <param name="name"></param>
        /// <returns></returns>
        /// <exception cref="Exception"></exception>
        internal async Task<AcmeClient> CreateAuthorizedClient(RunLevel runLevel, string? name = null)
        {
            // Create anonymous client if we need it
            _anonymousClient ??= await CreateAnonymousClient();

            // Try to load prexisting account
            var account = accountManager.LoadAccount(name);
            if (account != null)
            {
                if (!string.IsNullOrWhiteSpace(name))
                {
                    log.Information("Using existing named ACME account {named}: {kid}", name, account.Details.Kid);
                }
                else
                {
                    log.Information("Using existing default ACME account: {kid}", account.Details.Kid);
                }
            }
            else
            {
                log.Verbose("No account found, creating new one");
                account = await SetupAccount(_anonymousClient, runLevel);
                if (account == null)
                {
                    throw new Exception("AcmeClient was unable to find or create an account");
                }
                if (!string.IsNullOrWhiteSpace(name))
                {
                    log.Information("Created new named ACME account {named}: {kid}", name, account.Details.Kid);
                }
                else
                {
                    log.Information("Created new default ACME account: {kid}", account.Details.Kid);
                }
                // Save newly created account to disk
                await accountManager.StoreAccount(account, name);
            }

            // Create authorized account
            var httpClient = await GetAcmeHttpClient();
            var ret = new AcmeClient(httpClient, log, acmeLogger, settings, _anonymousClient.Directory, account);
            return ret;
        }

        /// <summary>
        /// HTTP client for the ACME server. When the base URI uses https,
        /// every request made by the client must use https as well.
        /// </summary>
        private Task<HttpClient> GetAcmeHttpClient() =>
            settings.BaseUri.Scheme == Uri.UriSchemeHttps ?
                proxy.GetHttpsOnlyHttpClient(settings.Acme.ValidateServerCertificate) :
                proxy.GetHttpClient(settings.Acme.ValidateServerCertificate);

        /// <summary>
        /// Guess where we might find the service directory, based on the base URI 
        /// </summary>
        /// <returns></returns>
        internal List<string> GetDirectorUrls()
        {
            var urlsToTry = new List<string>([""]);
            if (settings.BaseUri.Host.EndsWith(".letsencrypt.org") &&
                string.IsNullOrEmpty(settings.BaseUri.PathAndQuery.TrimEnd('/')))
            {
                // For Let's Encrypt, try the /directory endpoint first,
                // because historically we have only configured the host
                // name (e.g. https://acme-v02.api.letsencrypt.org/)
                urlsToTry.Insert(0, "directory");
            }
            else
            {
                // For other ACME providers, try the user specified endpoint
                // first,but offer fallback to /directory for backwards
                // compatiblity with how the client used to behave.
                urlsToTry.Insert(1, "directory");
            }
            return urlsToTry;
        }

        /// <summary>
        /// Make sure that we find a service directory
        /// </summary>
        /// <param name="client"></param>
        /// <returns></returns>
        private async Task<ServiceDirectory> EnsureServiceDirectory(AcmeProtocolClient client)
        {
            ServiceDirectory? directory = null;
            foreach (var urlToTry in GetDirectorUrls())
            {
                try
                {
                    log.Debug("Getting service directory from {url}...", string.IsNullOrWhiteSpace(urlToTry) ? settings.BaseUri : "/" + urlToTry);
                    directory = await client.Backoff(async () => await client.GetDirectoryAsync(urlToTry), log);
                    if (directory != null)
                    {
                        break;
                    }
                }
                catch
                {
                }
            }
            if (directory == null)
            {
                throw new Exception("Unable to get service directory");
            }
            var invalidUrl = FindInsecureDirectoryUrl(directory, settings.BaseUri);
            if (invalidUrl != null)
            {
                throw new Exception($"The service directory of {settings.BaseUri} contains {invalidUrl}, which is not an absolute https address");
            }
            return directory;
        }

        /// <summary>
        /// For a server with an https base URI, every endpoint in the directory
        /// must be an absolute https URL and the terms of service may not
        /// use plain http. Returns the first URL that does not comply.
        /// </summary>
        internal static string? FindInsecureDirectoryUrl(ServiceDirectory directory, Uri baseUri)
        {
            if (baseUri.Scheme != Uri.UriSchemeHttps)
            {
                return null;
            }
            string?[] endpoints = [
                directory.NewNonce,
                directory.NewAccount,
                directory.NewOrder,
                directory.NewAuthz,
                directory.RevokeCert,
                directory.KeyChange,
                directory.RenewalInfo
            ];
            foreach (var endpoint in endpoints)
            {
                if (string.IsNullOrWhiteSpace(endpoint))
                {
                    continue;
                }
                if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                {
                    return endpoint;
                }
            }
            var terms = directory.Meta?.TermsOfService;
            if (terms != null && Uri.TryCreate(terms, UriKind.Absolute, out var termsUri) && termsUri.Scheme == Uri.UriSchemeHttp)
            {
                return terms;
            }
            return null;
        }

        /// <summary>
        /// Get AcmeClient using the default account
        /// </summary>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        internal async Task<AcmeClient> GetClient(RunLevel runLevel, string? name = null)
        {
            var key = name ?? "";
            if (_authorizedClients.TryGetValue(key, out var value))
            {
                return value;
            }
            var ret = await CreateAuthorizedClient(runLevel, name) ?? throw new InvalidOperationException("Failed to initialize Acme client");
            _authorizedClients.Add(key, ret);
            return ret;
        }

        /// <summary>
        /// Setup a new ACME account
        /// </summary>
        /// <param name="client"></param>
        /// <returns></returns>
        private async Task<Account?> SetupAccount(AcmeProtocolClient client, RunLevel runLevel)
        {
            var termsOfServiceAgreed = false;
            if (client.Directory.Meta?.TermsOfService is string termsUrl)
            {
                try
                {
                    termsOfServiceAgreed = await AcceptTos(termsUrl, runLevel);
                }
                catch (Exception ex)
                {
                    log.Error(ex, "Unable to retrieve or present the terms of service");
                    return null;
                }
                if (!termsOfServiceAgreed)
                {
                    return null;
                }
            }

            var eabRequired = client.Directory?.Meta?.ExternalAccountRequired ?? false;
            var eabArgs = await acmeCredentials.FromArguments();

            // Warn about unneeded EAB
            if (!eabRequired && eabArgs != null)
            {
                inputService.CreateSpace();
                inputService.Show(null, "You have provided an external account binding key, even though " +
                    "the server does not indicate that this is required. We will attempt to register " +
                    "using this key anyway.");
                inputService.CreateSpace();
            }

            // Get EAB if required by the server
            if (eabRequired && eabArgs == null)
            {
                eabArgs = (settings.BaseUri.Host.Contains("zerossl.com")
                    ? await acmeCredentials.GetZeroSsl(runLevel)
                    : await acmeCredentials.GetRegular(runLevel)) ??
                    throw new Exception("Unable to retrieve required credentials");
            }

            // Get contacts 
            var contacts = eabArgs?.Contact != null ? 
                [eabArgs.Contact] 
                : await acmeCredentials.GetContacts(runLevel);

            var newAccount = accountManager.NewAccount();
            AccountDetails newAccountDetails;
            try
            {
                newAccountDetails = await CreateAccount(client, newAccount.Signer, contacts, eabArgs, termsOfServiceAgreed);
            }
            catch (AcmeProtocolException apex)
            {
                // Some non-ACME compliant server may not support ES256 or other
                // algorithms, so attempt fallback to RS256
                if (apex.ProblemType == ProblemType.BadSignatureAlgorithm && newAccount.Signer.KeyType != "RS256")
                {
                    newAccount = accountManager.NewAccount("RS256");
                    newAccountDetails = await CreateAccount(client, newAccount.Signer, contacts, eabArgs, termsOfServiceAgreed);
                }
                else
                {
                    throw;
                }
            }
            catch (Exception ex)
            {
                log.Error(ex, "Error creating account");
                return null;
            }
            if (newAccountDetails == default)
            {
                return null;
            }
            return new Account(newAccountDetails, newAccount.Signer);
        }

        /// <summary>
        /// Attempt to create an account using specific parameters
        /// </summary>
        private async Task<AccountDetails> CreateAccount(
            AcmeProtocolClient client, AccountSigner signer,
            string[]? contacts, EabCredential? eabCredential, bool termsOfServiceAgreed)
        {
            if (client.Account != null)
            {
                throw new Exception("Client already has an account!");
            }
            ExternalAccountBinding? externalAccount = null;
            if (eabCredential != null)
            {
                externalAccount = new ExternalAccountBinding(
                    eabCredential.Algorithm,
                    signer.JwsTool().ExportEab(),
                    eabCredential.KeyIdentifier,
                    eabCredential.Key,
                    client.Directory?.NewAccount ?? "");
            }
            await client.ChangeAccountKeyAsync(signer.JwsTool());
            return await client.Retry(
                () => client.CreateAccountAsync(
                    contacts,
                    termsOfServiceAgreed,
                    externalAccountBinding: externalAccount?.Payload() ?? null), log);
        }

        /// <summary>
        /// Largest terms of service document that is downloaded and stored.
        /// </summary>
        internal const int MaxTermsOfServiceSize = 5 * 1024 * 1024;

        /// <summary>
        /// Store the terms of service as a new regular file. An existing entry
        /// with the same name is removed first and is never written through.
        /// </summary>
        internal static async Task WriteTermsOfService(string path, ReadOnlyMemory<byte> content)
        {
            File.Delete(path);
            await using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            await file.WriteAsync(content);
        }

        /// <summary>
        /// Download the advertised terms and require explicit acceptance.
        /// </summary>
        private async Task<bool> AcceptTos(string termsUrl, RunLevel runLevel)
        {
            // ACMESharp's terms helper also returns the body of failed HTTP responses.
            using var http = await proxy.GetHttpClient(settings.Acme.ValidateServerCertificate);
            http.MaxResponseContentBufferSize = MaxTermsOfServiceSize;
            using var response = await http.GetAsync(termsUrl);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                log.Error("Unable to download the terms of service (HTTP {status})", (int)response.StatusCode);
                return false;
            }
            var content = await response.Content.ReadAsByteArrayAsync();
            if (content.AsSpan().Trim(" \t\r\n"u8).IsEmpty)
            {
                log.Error("The terms of service document is empty");
                return false;
            }

            // Use a local document name because the file can be opened with the shell.
            var filename = content.AsSpan().StartsWith("%PDF-"u8) ? "terms-of-service.pdf" : "terms-of-service.txt";
            var tosPath = Path.Combine(settings.Client.ConfigurationPath, filename);
            log.Verbose("Writing terms of service to {path}", tosPath);
            await WriteTermsOfService(tosPath, content);
            if (arguments.GetArguments<AccountArguments>()?.AcceptTos ?? false)
            {
                return true;
            }
            if (runLevel.HasFlag(RunLevel.Unattended))
            {
                log.Error("Please review terms of service at {tosPath} and add {accepttos} to your command line if you agree.", tosPath, "--accepttos");
                return false;
            }
            return await PresentTermsOfService(inputService, tosPath, Environment.IsPrivilegedProcess);
        }

        internal static async Task<bool> PresentTermsOfService(IInputService inputService, string tosPath, bool isPrivileged)
        {
            inputService.CreateSpace();
            inputService.Show("Terms of service", tosPath);
            inputService.CreateSpace();
            if (!isPrivileged && await inputService.PromptYesNo("Open in default application?", false))
            {
                using var viewer = Process.Start(new ProcessStartInfo
                {
                    FileName = tosPath,
                    UseShellExecute = true
                });
            }
            return await inputService.PromptYesNo("Do you agree with the terms?", false);
        }

        /// <summary>
        /// Update email address for the current account
        /// </summary>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        internal async Task ChangeContacts(RunLevel runLevel, string? name = null)
        {
            var client = await GetClient(runLevel, name);
            var contacts = await acmeCredentials.GetContacts(runLevel);
            var newDetails = await client.UpdateAccountAsync(contacts);
            if (newDetails.Payload != null)
            {
                client.Account.Details = newDetails;
                await accountManager.StoreAccount(client.Account, name);
            }
        }

        /// <summary>
        /// Deactivate the current account, which will prevent it from being used for future requests.
        /// </summary>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        internal async Task Deactivate(RunLevel runLevel, string? name = null)
        {
            var client = await GetClient(runLevel, name);
            var newDetails = await client.DeactivateAccount();
            if (newDetails.Payload != null)
            {
                await accountManager.Delete(name);
            }
        }
    }
}
