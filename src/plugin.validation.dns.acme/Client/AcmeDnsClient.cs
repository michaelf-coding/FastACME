// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    internal class AcmeDnsClient
    {
        private readonly IProxyService _proxy;
        private readonly LookupClientProvider _dnsClient;
        private readonly ILogService _log;
        private readonly AcmeRegistrationProtection _registrations;
        private readonly Uri _baseUri;
        private readonly NetworkCredentialOptions? _credential;
        private readonly SecretServiceManager _secretService;
        private readonly IInputService? _input;
        private readonly ISettings _settings;

        public AcmeDnsClient(LookupClientProvider dnsClient, IProxyService proxy, ILogService log,
                             ISettings settings, IInputService? input, AcmeOptions options,
                             SecretServiceManager secretService, ProtectedStringFactory protection)
        {
            var endpoint = options.Normalize(protection);
            _settings = settings;
            _baseUri = new Uri(endpoint.BaseUri!);
            _credential = endpoint.Credential;
            _registrations = new AcmeRegistrationProtection(settings, protection, log);
            _secretService = secretService;
            _proxy = proxy;
            _dnsClient = dnsClient;
            _log = log;
            _input = input;
        }

        public async Task<bool> EnsureRegistration(string domain, bool interactive)
        {
            var file = _registrations.FileForDomain(_baseUri, domain);
            RegisterResponse? registration;
            try
            {
                registration = await _registrations.Read(file);
            }
            catch (Exception ex)
            {
                LogReadFailure(domain, ex);
                return false;
            }
            if (registration == null)
            {
                if (!interactive || _input == null)
                {
                    _log.Error("No previous acme-dns registration found for domain {domain}", domain);
                    return false;
                }
                _log.Information("Creating new acme-dns registration for domain {domain}", domain);
                registration = await Register();
                if (registration == null)
                {
                    return false;
                }
                try
                {
                    // Keep the issued credentials even if the user pauses DNS setup.
                    await _registrations.Create(file, registration);
                }
                catch
                {
                    _log.Error("Unable to save the acme-dns registration for {domain}. Check permissions and encryption settings.", domain);
                    return false;
                }
                _input.CreateSpace();
                _input.Show("Domain", domain);
                _input.Show("Record", $"_acme-challenge.{domain}");
                _input.Show("Type", "CNAME");
                _input.Show("Content", registration.Fulldomain.TrimEnd('.') + ".");
                _input.Show("Note", "Some DNS control panels add the final dot automatically. Only one is required.");
                if (!await _input.Wait("Please press <Enter> after you've created and verified the record"))
                {
                    _log.Warning("User aborted");
                    return false;
                }
            }
            else
            {
                _log.Information("Existing acme-dns registration for domain {domain} found", domain);
                _log.Information("Record: _acme-challenge.{domain}", domain);
                _log.Information("CNAME: {cname}", registration.Fulldomain);
            }
            return await VerifyRegistration(domain, registration.Fulldomain, interactive);
        }

        private async Task<bool> VerifyRegistration(string domain, string fullDomain, bool interactive)
        {
            do
            {
                if (await VerifyCname(domain, fullDomain))
                {
                    return true;
                }
                else if (interactive && _input != null)
                {
                    if (!await _input.PromptYesNo("Press 'Y' or <Enter> to retry, or 'N' to skip this step.", true))
                    {
                        _log.Warning("Verification of acme-dns configuration skipped.");
                        return true;
                    }
                }
                else
                {
                    return false;
                }
            }
            while (true);
        }

        private async Task<bool> VerifyCname(string domain, string expected)
        {
            try
            {
                var authority = await _dnsClient.GetAuthority(domain, false);
                var result = authority.Nameservers.ToList();
                _log.Debug("Configuration will now be checked at name servers: {address}",
                    string.Join(", ", result.Select(x => x.IpAddress)));

                // Parallel queries
                var answers = await Task.WhenAll(result.Select(client => client.GetCname($"_acme-challenge.{domain}")));

                // Loop through results
                for (var i = 0; i < result.Count; i++)
                {
                    var currentClient = result[i];
                    var currentResult = answers[i];
                    if (string.Equals(expected.TrimEnd('.'), currentResult?.TrimEnd('.'), StringComparison.OrdinalIgnoreCase))
                    {
                        _log.Verbose("Verification of CNAME record successful at server {server}", currentClient.IpAddress);
                    }
                    else
                    {
                        _log.Warning("Verification failed, {domain} found value {found} but expected {expected} at server {server}",
                            $"_acme-challenge.{domain}",
                            currentResult ?? "(null)",
                            expected,
                            currentClient.IpAddress);
                        return false;
                    }
                }
                _log.Information("Verification of acme-dns configuration successful.");
                return true;
            }
            catch (Exception ex)
            {
                _log.Error(ex, "Unable to verify acme-dns configuration.");
                return false;
            }
        }

        private async Task<RegisterResponse?> Register()
        {
            try
            {
                using var client = await Client();
                if (client == null)
                {
                    return null;
                }
                using var content = new StringContent("");
                using var response = await client.PostAsync("register", content);
                if (!response.IsSuccessStatusCode)
                {
                    _log.Error("acme-dns registration failed (HTTP {status})", (int)response.StatusCode);
                    return null;
                }
                return RegisterResponse.Parse(await response.Content.ReadAsStringAsync());
            }
            catch (Exception ex)
            {
                // A response, reason phrase or exception message may contain credentials.
                _log.Error("Error creating acme-dns registration ({error})", ex.GetType().Name);
                return null;
            }
        }

        public async Task<bool> Update(string domain, string token)
        {
            RegisterResponse? reg;
            try
            {
                reg = await _registrations.Read(_registrations.FileForDomain(_baseUri, domain));
            }
            catch (Exception ex)
            {
                LogReadFailure(domain, ex);
                return false;
            }
            if (reg == null)
            {
                _log.Error("No registration found for domain {domain}", domain);
                return false;
            }
            if (_settings.Validation.Dns.PreValidation.Enabled && !await VerifyCname(domain, reg.Fulldomain))
            {
                _log.Warning("Registration for domain {domain} appears invalid", domain);
            }
            try
            {
                using var client = await Client();
                if (client == null)
                {
                    return false;
                }
                client.DefaultRequestHeaders.Add("X-Api-User", reg.UserName);
                client.DefaultRequestHeaders.Add("X-Api-Key", reg.Password);
                var request = new UpdateRequest { Subdomain = reg.Subdomain, Token = token };
                _log.Debug("Sending update to acme-dns server {host} for domain {domain}", _baseUri.Host, domain);
                using var content = new StringContent(
                    JsonSerializer.Serialize(request, AcmeJson.Default.UpdateRequest), Encoding.UTF8, "application/json");
                using var response = await client.PostAsync("update", content);
                if (!response.IsSuccessStatusCode)
                {
                    _log.Error("acme-dns update for {domain} failed (HTTP {status})", domain, (int)response.StatusCode);
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                _log.Error("Error updating acme-dns registration for {domain} ({error})", domain, ex.GetType().Name);
                return false;
            }
        }

        // Exception messages may include file content, so only the kind of failure is reported.
        private void LogReadFailure(string domain, Exception ex)
        {
            if (ex is UnfinishedRegistrationWriteException unfinished)
            {
                _log.Error("An unfinished write blocks the acme-dns registration for {domain}. " +
                    "If no other FastACME process is running, check the registration and remove {file}.", domain, unfinished.File);
            }
            else if (ex is FileTrustException)
            {
                _log.Error("The acme-dns registration for {domain} was not used. {message}", domain, ex.Message);
            }
            else
            {
                _log.Error("Unable to read or protect the acme-dns registration for {domain}. Check permissions and encryption settings.", domain);
            }
        }

        private async Task<HttpClient?> Client()
        {
            string? userInfo = null;
            if (_credential != null)
            {
                if (_credential.Password?.Error == true)
                {
                    _log.Error("Unable to read acme-dns credentials.");
                    return null;
                }
                var password = await _secretService.EvaluateSecret(_credential.Password);
                if (_credential.Password?.Value?.StartsWith(SecretServiceManager.VaultPrefix) == true &&
                    (string.IsNullOrEmpty(password) || password == _credential.Password.Value))
                {
                    _log.Error("Unable to resolve the acme-dns vault password.");
                    return null;
                }
                userInfo = $"{_credential.UserName}:{password}";
            }
            var httpClient = await _proxy.GetSensitiveHttpClient();
            httpClient.BaseAddress = _baseUri;
            if (userInfo != null)
            {
                var authInfo = Convert.ToBase64String(Encoding.UTF8.GetBytes(userInfo));
                var authHeader = new AuthenticationHeaderValue("Basic", authInfo);
                httpClient.DefaultRequestHeaders.Authorization = authHeader;
            }
            return httpClient;
        }
    }
}
