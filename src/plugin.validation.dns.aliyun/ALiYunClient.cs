using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// The calls of the Alibaba Cloud DNS API (Alidns 2015-01-09) that the plugin needs,
    /// signed with ACS3-HMAC-SHA256
    /// https://www.alibabacloud.com/help/en/sdk/product-overview/v3-request-structure-and-signature
    /// </summary>
    internal sealed class ALiYunClient(HttpClient http, string server, string accessKeyId, string accessKeySecret)
    {
        private const string Algorithm = "ACS3-HMAC-SHA256";
        private const string ApiVersion = "2015-01-09";

        internal const int PageSize = 100;

        internal sealed record DomainItem(string? DomainName);
        internal sealed record DomainItems(List<DomainItem>? Domain);
        internal sealed record DomainPage(long? TotalCount, long? PageNumber, DomainItems? Domains);
        internal sealed record DomainRecord(string? RecordId, string? DomainName, string? RR, string? Type, string? Value);
        private sealed record Error(string? Code, string? Message, string? RequestId);

        private readonly Uri _endpoint = Endpoint(server);

        internal Task<DomainPage> GetDomains(int page) =>
            Send<DomainPage>("DescribeDomains", new()
            {
                ["PageNumber"] = page.ToString(CultureInfo.InvariantCulture),
                ["PageSize"] = PageSize.ToString(CultureInfo.InvariantCulture)
            });

        internal async Task<string?> AddTxtRecord(string domain, string name, string value) =>
            (await Send<DomainRecord>("AddDomainRecord", new()
            {
                ["DomainName"] = domain,
                ["RR"] = name,
                ["Type"] = "TXT",
                ["Value"] = value
            })).RecordId;

        internal Task<DomainRecord> GetRecord(string id) =>
            Send<DomainRecord>("DescribeDomainRecordInfo", new() { ["RecordId"] = id });

        /// <summary>
        /// Delete a record and return the identifier that the server confirms
        /// </summary>
        internal async Task<string?> DeleteRecord(string id) =>
            (await Send<DomainRecord>("DeleteDomainRecord", new() { ["RecordId"] = id })).RecordId;

        /// <summary>
        /// The setting contains a host name, optionally with a port
        /// </summary>
        private static Uri Endpoint(string server) =>
            Uri.TryCreate($"https://{server}/", UriKind.Absolute, out var uri) &&
            uri.PathAndQuery == "/" && uri.Fragment == "" && uri.UserInfo == ""
                ? uri
                : throw new InvalidOperationException($"The Aliyun server {server} is not a valid host name.");

        private async Task<T> Send<T>(string action, Dictionary<string, string> parameters)
        {
            using var request = CreateRequest(_endpoint, action, parameters, accessKeyId, accessKeySecret,
                DateTimeOffset.UtcNow, Guid.NewGuid().ToString());
            using var response = await http.SendAsync(request);
            if (!response.IsSuccessStatusCode)
            {
                var error = await ReadError(response);
                throw new HttpRequestException(
                    $"Aliyun refused {action} with status {(int)response.StatusCode}." +
                    (error?.Code == null ? "" : $" {error.Code}: {error.Message} (request {error.RequestId})"),
                    null, response.StatusCode);
            }
            return await response.Content.ReadFromJsonAsync<T>()
                ?? throw new InvalidDataException($"Aliyun returned an empty response to {action}.");
        }

        private static async Task<Error?> ReadError(HttpResponseMessage response)
        {
            try
            {
                return await response.Content.ReadFromJsonAsync<Error>();
            }
            catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
            {
                // A proxy or gateway can answer with something else than JSON.
                return null;
            }
        }

        /// <summary>
        /// Create a signed request. All parameters are sent in the query and the body is empty.
        /// </summary>
        internal static HttpRequestMessage CreateRequest(
            Uri endpoint, string action, Dictionary<string, string> parameters,
            string accessKeyId, string accessKeySecret, DateTimeOffset date, string nonce)
        {
            var query = string.Join("&", parameters
                .OrderBy(p => p.Key, StringComparer.Ordinal)
                .Select(p => $"{Uri.EscapeDataString(p.Key)}={Uri.EscapeDataString(p.Value)}"));
            var body = Array.Empty<byte>();
            var bodyHash = Convert.ToHexStringLower(SHA256.HashData(body));
            var headers = new SortedDictionary<string, string>(StringComparer.Ordinal)
            {
                ["host"] = endpoint.IsDefaultPort ? endpoint.IdnHost : $"{endpoint.IdnHost}:{endpoint.Port}",
                ["x-acs-action"] = action,
                ["x-acs-content-sha256"] = bodyHash,
                ["x-acs-date"] = date.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
                ["x-acs-signature-nonce"] = nonce,
                ["x-acs-version"] = ApiVersion
            };
            var signedHeaders = string.Join(";", headers.Keys);
            var canonicalRequest = string.Join("\n",
                "POST", "/", query,
                string.Concat(headers.Select(h => $"{h.Key}:{h.Value}\n")),
                signedHeaders, bodyHash);
            var stringToSign = $"{Algorithm}\n{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonicalRequest)))}";
            var signature = Convert.ToHexStringLower(HMACSHA256.HashData(
                Encoding.UTF8.GetBytes(accessKeySecret), Encoding.UTF8.GetBytes(stringToSign)));

            var request = new HttpRequestMessage(HttpMethod.Post, new Uri(endpoint, $"/?{query}"))
            {
                Content = new ByteArrayContent(body)
            };
            foreach (var (name, value) in headers)
            {
                request.Headers.TryAddWithoutValidation(name, value);
            }
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            request.Headers.TryAddWithoutValidation("Authorization",
                $"{Algorithm} Credential={accessKeyId},SignedHeaders={signedHeaders},Signature={signature}");
            return request;
        }
    }
}
