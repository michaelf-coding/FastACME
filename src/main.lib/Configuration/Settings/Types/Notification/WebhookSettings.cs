using System.Collections.Generic;

namespace PKISharp.WACS.Configuration.Settings.Types.Notification
{
    public interface IWebhookNotificationSettings
    {
        /// <summary>
        /// Address that receives a POST request for each notification
        /// </summary>
        string? Url { get; }

        /// <summary>
        /// Additional request headers in the form "Name: value"
        /// </summary>
        IReadOnlyList<string> Headers { get; }

        /// <summary>
        /// JSON document to send instead of the default one
        /// </summary>
        string? Body { get; }

        /// <summary>
        /// Send notifications to an address that does not use https
        /// </summary>
        bool AllowInsecureUrl { get; }

        /// <summary>
        /// Send a notification for created and renewed certificates,
        /// instead of only for failures
        /// </summary>
        bool NotifyOnSuccess { get; }

        /// <summary>
        /// Send a notification when a new version of
        /// the program is available
        /// </summary>
        bool NotifyOnUpdate { get; }
    }

    internal class InheritWebhookNotificationSettings(params IEnumerable<WebhookNotificationSettings?> chain) : InheritSettings<WebhookNotificationSettings>(chain), IWebhookNotificationSettings
    {
        public string? Url => Get(x => x.Url);
        public IReadOnlyList<string> Headers => Get(x => x.Headers) ?? [];
        public string? Body => Get(x => x.Body);
        public bool AllowInsecureUrl => Get(x => x.AllowInsecureUrl) ?? false;
        public bool NotifyOnSuccess => Get(x => x.NotifyOnSuccess) ?? false;
        public bool NotifyOnUpdate => Get(x => x.NotifyOnUpdate) ?? false;
    }

    public class WebhookNotificationSettings
    {
        [SettingsValue(
            SubType = "secret",
            Description = "Address that receives a <code>POST</code> request with a JSON document for each notification. " +
            "The address must use <code>https</code>. If it contains a token, store it in the vault and use a reference " +
            "like <code>vault://json/webhook</code>.")]
        public string? Url { get; set; }

        [SettingsValue(
            SubType = "secret",
            Description = "Additional request headers, each in the form <code>Name: value</code>. A value may contain " +
            "secrets, e.g. <code>Authorization: Bearer {vault://json/token}</code>.")]
        public List<string>? Headers { get; set; }

        [SettingsValue(
            NullBehaviour = "sends a document with all details of the event",
            Description = "JSON document to send, for services that expect a specific format. Strings in the document may " +
            "include the tokens <code>{Message}</code> (one or more lines of text that describe the event), " +
            "<code>{EventType}</code> (created, success, success-with-errors, failure, cancel, update, test), " +
            "<code>{RenewalId}</code>, <code>{FriendlyName}</code>, <code>{ComputerName}</code>, <code>{Errors}</code>, " +
            "<code>{Log}</code>, <code>{UpdateVersion}</code> and <code>{UpdateUrl}</code> (for the update event), " +
            "and <code>{vault://json/key}</code> for secrets.")]
        public string? Body { get; set; }

        [SettingsValue(
            Default = "false",
            Description = "Send notifications to an address that does not use <code>https</code>.",
            Warning = "Notifications and request headers are sent without encryption while this is enabled.")]
        public bool? AllowInsecureUrl { get; set; }

        [SettingsValue(
            Default = "false",
            Description = "Send a notification when a certificate has been successfully created or " +
            "renewed, as opposed to the default behavior that only sends failure notifications.")]
        public bool? NotifyOnSuccess { get; set; }

        [SettingsValue(
            Default = "false",
            Description = "Send one notification for each new version of the program. Requires " +
            "<code>Client.UpdateCheck</code> and the scheduled renewal run.")]
        public bool? NotifyOnUpdate { get; set; }
    }
}
