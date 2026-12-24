using PKISharp.WACS.Clients;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Interfaces;
using Serilog.Events;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.NotificationPlugins
{
    /// <summary>
    /// Send notifications as a JSON document to a web address
    /// </summary>
    internal partial class NotificationTargetWebhook(
        ILogService log,
        ISettings settings,
        IProxyService proxyService,
        SecretServiceManager secretServiceManager) : INotificationTarget
    {
        /// <summary>
        /// Chat services refuse messages that are too long,
        /// the lowest known limit is 2000 characters.
        /// </summary>
        internal const int MaxMessageLength = 1500;

        internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

        private sealed record Event(
            string Type,
            string Summary,
            Renewal? Renewal = null,
            IEnumerable<MemoryEntry>? Log = null,
            IEnumerable<string>? Errors = null,
            AvailableUpdate? Update = null);

        public string Label => "Webhook";
        public bool NotifyOnSuccess => settings.Notification.Webhook?.NotifyOnSuccess == true;
        public bool NotifyOnUpdate => settings.Notification.Webhook?.NotifyOnUpdate == true;

        public State State
        {
            get
            {
                var url = settings.Notification.Webhook?.Url;
                if (string.IsNullOrWhiteSpace(url))
                {
                    return State.DisabledState("No address configured");
                }
                // The value of a vault reference is tested when it is used
                if (!url.StartsWith(SecretServiceManager.VaultPrefix) && !TryGetAddress(url, out _, out var error))
                {
                    return State.DisabledState(error);
                }
                return State.EnabledState();
            }
        }

        private string ComputerName => string.IsNullOrEmpty(settings.Notification.ComputerName) ?
            Environment.MachineName :
            settings.Notification.ComputerName;

        public Task SendCreated(Renewal renewal, IEnumerable<MemoryEntry> log) =>
            Send(new("created", $"Certificate {renewal.LastFriendlyName} created on {ComputerName}", renewal, log));

        public Task SendSuccess(Renewal renewal, IEnumerable<MemoryEntry> log)
        {
            var errors = log.Where(l => l.Level == LogEventLevel.Error).Select(l => l.Message).ToList();
            return errors.Count > 0 ?
                Send(new("success-with-errors", $"Certificate {renewal.LastFriendlyName} renewed with errors on {ComputerName}", renewal, log, errors)) :
                Send(new("success", $"Certificate {renewal.LastFriendlyName} renewed on {ComputerName}", renewal, log));
        }

        public Task SendFailure(Renewal renewal, IEnumerable<MemoryEntry> log, IEnumerable<string> errors) =>
            Send(new("failure", $"Renewal of certificate {renewal.LastFriendlyName} failed on {ComputerName}", renewal, log, errors));

        public Task SendCancel(Renewal renewal) =>
            Send(new("cancel", $"Renewal of certificate {renewal.LastFriendlyName} cancelled on {ComputerName}", renewal));

        public Task<bool> SendUpdate(AvailableUpdate update) =>
            Send(new("update", $"{update.Title} is available for {ComputerName}: {update.Notes}", Update: update));

        public async Task SendTest()
        {
            if (await Send(new("test", $"Test notification from {ComputerName}")))
            {
                log.Information("Test notification sent!");
            }
        }

        /// <summary>
        /// Send a single event. Errors are logged without the address, headers
        /// and response, because any of those may contain a secret.
        /// </summary>
        private async Task<bool> Send(Event data)
        {
            var webhook = settings.Notification.Webhook!;
            if (!TryGetAddress(await secretServiceManager.EvaluateSecret(webhook.Url), out var address, out var error))
            {
                log.Error("Unable to send webhook notification: {error}", error);
                return false;
            }
            if (address!.Scheme == Uri.UriSchemeHttp && !address.IsLoopback)
            {
                log.Warning("Sending webhook notification without encryption. Continuing because Notification.Webhook.AllowInsecureUrl is enabled.");
            }
            var body = await CreateBody(webhook.Body, data);
            if (body == null)
            {
                return false;
            }
            using var request = new HttpRequestMessage(HttpMethod.Post, address)
            {
                Content = new ByteArrayContent(body)
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            foreach (var header in webhook.Headers)
            {
                if (!await AddHeader(request, header))
                {
                    return false;
                }
            }

            using var client = await proxyService.GetSensitiveHttpClient();
            using var timeout = new CancellationTokenSource(Timeout);
            try
            {
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                if (response.IsSuccessStatusCode)
                {
                    log.Debug("Webhook notification sent");
                    return true;
                }
                log.Error("Unable to send webhook notification: the server returned status {status}", (int)response.StatusCode);
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested)
            {
                log.Error("Unable to send webhook notification: no response within {seconds} seconds", (int)Timeout.TotalSeconds);
            }
            catch (HttpRequestException ex)
            {
                log.Error("Unable to send webhook notification: {error}", ex.Message);
            }
            return false;
        }

        /// <summary>
        /// Test if notifications can be sent to the configured address
        /// </summary>
        private bool TryGetAddress(string? value, out Uri? address, out string error)
        {
            error = "";
            if (!Uri.TryCreate(value, UriKind.Absolute, out address) ||
                (address.Scheme != Uri.UriSchemeHttps && address.Scheme != Uri.UriSchemeHttp) ||
                string.IsNullOrEmpty(address.Host))
            {
                error = "Notification.Webhook.Url is not a valid https address";
            }
            else if (address.Scheme == Uri.UriSchemeHttp && !address.IsLoopback && settings.Notification.Webhook?.AllowInsecureUrl != true)
            {
                error = "Notification.Webhook.Url does not use https. Set Notification.Webhook.AllowInsecureUrl to use it anyway";
            }
            return error.Length == 0;
        }

        private async Task<bool> AddHeader(HttpRequestMessage request, string header)
        {
            var separator = header.IndexOf(':');
            var name = separator < 0 ? "" : header[..separator].Trim();
            if (name.Length == 0)
            {
                log.Error("Unable to send webhook notification: entries of Notification.Webhook.Headers must have the form \"Name: value\"");
                return false;
            }
            var value = await ReplaceTokens(header[(separator + 1)..].Trim(), [], x => x);
            if (value == null)
            {
                return false;
            }
            try
            {
                if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                {
                    request.Content!.Headers.ContentType = MediaTypeHeaderValue.Parse(value);
                }
                else
                {
                    request.Headers.Remove(name);
                    request.Headers.Add(name, value);
                }
                return true;
            }
            catch (Exception ex) when (ex is FormatException or InvalidOperationException)
            {
                // The message of the exception contains the value
                log.Error("Unable to send webhook notification: header {name} is not valid", name);
                return false;
            }
        }

        private async Task<byte[]?> CreateBody(string? template, Event data)
        {
            if (string.IsNullOrWhiteSpace(template))
            {
                return DefaultBody(data);
            }
            var replacements = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
            {
                { "Message", Message(data) },
                { "EventType", data.Type },
                { "RenewalId", data.Renewal?.Id },
                { "FriendlyName", data.Renewal?.LastFriendlyName },
                { "ComputerName", ComputerName },
                { "Errors", string.Join("\n", data.Errors ?? []) },
                { "Log", string.Join("\n", (data.Log ?? []).Select(x => $"{x.Level}: {x.Message}")) },
                { "UpdateVersion", data.Update?.Version.ToString() },
                { "UpdateUrl", data.Update?.Notes }
            };
            var json = await ReplaceTokens(template, replacements, x => JsonEncodedText.Encode(x).ToString());
            if (json == null)
            {
                return null;
            }
            try
            {
                using var _ = JsonDocument.Parse(json);
            }
            catch (JsonException)
            {
                log.Error("Unable to send webhook notification: Notification.Webhook.Body is not a valid JSON document");
                return null;
            }
            return Encoding.UTF8.GetBytes(json);
        }

        /// <summary>
        /// Replace the known tokens. Text that comes from a
        /// replacement is not searched for other tokens.
        /// </summary>
        /// <returns>Null when a secret is not available. The reason has been logged.</returns>
        private async Task<string?> ReplaceTokens(string template, Dictionary<string, string?> replacements, Func<string, string> encode)
        {
            var ret = new StringBuilder();
            var position = 0;
            foreach (Match match in TokenRegex().Matches(template))
            {
                ret.Append(template, position, match.Index - position);
                position = match.Index + match.Length;
                var token = match.Groups[1].Value;
                if (replacements.TryGetValue(token, out var value))
                {
                    ret.Append(encode(value ?? ""));
                }
                else if (token.StartsWith(SecretServiceManager.VaultPrefix))
                {
                    var secret = await secretServiceManager.EvaluateSecret(token);
                    if (string.IsNullOrEmpty(secret) || secret == token)
                    {
                        log.Error("Unable to send webhook notification: a secret used in Notification.Webhook has no value");
                        return null;
                    }
                    ret.Append(encode(secret));
                }
                else
                {
                    ret.Append(match.Value);
                }
            }
            return ret.Append(template, position, template.Length - position).ToString();
        }

        /// <summary>
        /// Description of the event for services that only accept text
        /// </summary>
        private static string Message(Event data)
        {
            var ret = string.Join("\n", new[] { data.Summary }.Concat(data.Errors ?? []));
            if (ret.Length <= MaxMessageLength)
            {
                return ret;
            }
            var length = MaxMessageLength - 1;
            return ret[..(char.IsHighSurrogate(ret[length - 1]) ? length - 1 : length)] + "…";
        }

        /// <summary>
        /// Document with all details of the event. Properties may be
        /// added in future versions, but not renamed or removed.
        /// </summary>
        private byte[] DefaultBody(Event data)
        {
            using var stream = new MemoryStream();
            using (var writer = new Utf8JsonWriter(stream))
            {
                writer.WriteStartObject();
                writer.WriteString("event", data.Type);
                writer.WriteString("message", Message(data));
                writer.WriteString("time", DateTime.UtcNow);
                writer.WriteString("computerName", ComputerName);
                writer.WriteString("version", VersionService.DisplayVersion);
                if (data.Renewal != null)
                {
                    writer.WriteStartObject("renewal");
                    writer.WriteString("id", data.Renewal.Id);
                    writer.WriteString("friendlyName", data.Renewal.LastFriendlyName);
                    writer.WriteEndObject();
                }
                if (data.Update != null)
                {
                    writer.WriteStartObject("update");
                    writer.WriteString("version", data.Update.Version.ToString());
                    writer.WriteString("url", data.Update.Notes);
                    writer.WriteBoolean("security", data.Update.Security);
                    writer.WriteEndObject();
                }
                writer.WriteStartArray("errors");
                foreach (var error in data.Errors ?? [])
                {
                    writer.WriteStringValue(error);
                }
                writer.WriteEndArray();
                writer.WriteStartArray("log");
                foreach (var entry in data.Log ?? [])
                {
                    writer.WriteStartObject();
                    writer.WriteString("level", entry.Level.ToString());
                    writer.WriteString("message", entry.Message);
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
                writer.WriteEndObject();
            }
            return stream.ToArray();
        }

        [GeneratedRegex("{([^{}\"\\s]+)}")]
        private static partial Regex TokenRegex();
    }
}
