using System.Collections.Generic;

namespace PKISharp.WACS.Configuration.Settings.Types.Notification
{
    public interface IScriptNotificationSettings
    {
        /// <summary>
        /// Path to external script or program to run for notifications.
        /// Supported extensions: .ps1, .sh, .exe, .bat, .cmd (Windows only).
        /// </summary>
        string? Path { get; }

        /// <summary>
        /// Parameters for the notification script. May include tokens 
        /// like {EventType}, {RenewalId}, {FriendlyName}, {Errors}, 
        /// {Log} (base64-encoded), and {vault://json/key} for secrets.
        /// Each value is also available to the script as an environment
        /// variable, e.g. FASTACME_ERRORS.
        /// </summary>
        string? Parameters { get; }

        /// <summary>
        /// Send a script notification when a certificate 
        /// has been successfully created or renewed, as 
        /// opposed to the default behavior that only sends
        /// failure notifications.
        /// </summary>
        bool NotifyOnSuccess { get; }

        /// <summary>
        /// Run the script when a new version of
        /// the program is available.
        /// </summary>
        bool NotifyOnUpdate { get; }
    }

    internal class InheritScriptNotificationSettings(params IEnumerable<ScriptNotificationSettings?> chain) : InheritSettings<ScriptNotificationSettings>(chain), IScriptNotificationSettings
    {
        public string? Path => Get(x => x.Path);
        public string? Parameters => Get(x => x.Parameters);
        public bool NotifyOnSuccess => Get(x => x.NotifyOnSuccess) ?? true;
        public bool NotifyOnUpdate => Get(x => x.NotifyOnUpdate) ?? false;
    }

    public class ScriptNotificationSettings
    {
        [SettingsValue(
            Description = "Path to external script or program to run for notifications. " +
            "Supported extensions: <code>.ps1</code>, <code>.sh</code>, <code>.exe</code>, " +
            "<code>.bat</code>, <code>.cmd</code> (Windows only).")]
        public string? Path { get; set; }

        [SettingsValue(
            Description = "Parameters for the notification script. May include tokens like " +
            "<code>{EventType}</code> (created, success, success-with-errors, failure, cancel, update, test), " +
            "<code>{RenewalId}</code>, <code>{FriendlyName}</code>, <code>{Errors}</code>, " +
            "<code>{Log}</code> (base64-encoded), <code>{UpdateVersion}</code> and <code>{UpdateUrl}</code> " +
            "(for the update event), and <code>{vault://json/key}</code> for secrets. " +
            "Each value is also available to the script as an environment variable named <code>FASTACME_</code> " +
            "followed by the token name in capitals, e.g. <code>FASTACME_ERRORS</code>.")]
        public string? Parameters { get; set; }

        [SettingsValue(
            Default = "false",
            Description = "Send a script notification when a certificate has been successfully created or " +
            "renewed, as opposed to the default behavior that only sends failure notifications.")]
        public bool? NotifyOnSuccess { get; set; }

        [SettingsValue(
            Default = "false",
            Description = "Run the script once with event type <code>update</code> for each new version of the " +
            "program. Requires <code>Client.UpdateCheck</code> and the scheduled renewal run.")]
        public bool? NotifyOnUpdate { get; set; }
    }
}
