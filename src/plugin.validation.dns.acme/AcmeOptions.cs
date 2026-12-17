// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Plugins.Base.Options;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [JsonSerializable(typeof(AcmeOptions))]
    [JsonSerializable(typeof(StoredAcmeOptions))]
    [JsonSerializable(typeof(UpdateRequest))]
    [JsonSerializable(typeof(RegisterResponse))]
    [JsonSerializable(typeof(StoredRegistration))]
    internal partial class AcmeJson : JsonSerializerContext
    {
        public AcmeJson(WacsJsonPluginsOptionsFactory optionsFactory, ProtectedStringFactory protection)
            : base(CreateOptions(optionsFactory, protection)) { }

        private static JsonSerializerOptions CreateOptions(WacsJsonPluginsOptionsFactory factory, ProtectedStringFactory protection)
        {
            var options = factory.Options;
            options.Converters.Add(new AcmeOptionsConverter(protection));
            return options;
        }
    }

    [JsonConverter(typeof(AcmeOptionsConverter))]
    public class AcmeOptions : ValidationPluginOptions
    {
        public string? BaseUri { get; set; }
        public NetworkCredentialOptions? Credential { get; set; }

        internal const string InvalidEndpoint = "acme-dns requires an absolute HTTPS URI without a query or fragment.";

        internal static bool TryEndpoint(string? value, [NotNullWhen(true)] out Uri? uri, bool requireHttps = true) =>
            Uri.TryCreate(value, UriKind.Absolute, out uri) &&
            (uri.Scheme == Uri.UriSchemeHttps || (!requireHttps && uri.Scheme == Uri.UriSchemeHttp)) &&
            uri.Host.Length != 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0;

        // Old renewals can still be opened for editing, but HTTP endpoints cannot be used.
        internal AcmeOptions Normalize(ProtectedStringFactory? protection, bool requireHttps = true)
        {
            // The plugin catalog round-trips descriptors containing only a plugin ID.
            // Every actual client still requires a complete HTTPS endpoint.
            if (!requireHttps && BaseUri == null && Credential == null)
            {
                return new AcmeOptions { Plugin = Plugin };
            }
            if (!TryEndpoint(BaseUri, out var uri, requireHttps))
            {
                throw new ArgumentException(InvalidEndpoint);
            }
            var credential = Credential;
            if (uri.UserInfo.Length != 0)
            {
                if (credential == null)
                {
                    var parts = uri.UserInfo.Split(':', 2);
                    var password = parts.Length == 2 ? Uri.UnescapeDataString(parts[1]) : null;
                    // A literal URL password must never become a vault lookup after migration.
                    if (protection == null || password?.StartsWith(SecretServiceManager.VaultPrefix) == true)
                    {
                        throw new JsonException("Use separate acme-dns username and password options.");
                    }
                    credential = new NetworkCredentialOptions(Uri.UnescapeDataString(parts[0]), protection.Create(password));
                }
                uri = new UriBuilder(uri) { UserName = "", Password = "" }.Uri;
            }
            if (credential != null && (string.IsNullOrWhiteSpace(credential.UserName) || credential.UserName.Contains(':')))
            {
                throw new ArgumentException("Basic Authentication requires a username without ':'.");
            }
            // Relative requests must stay under the configured service path.
            var endpoint = uri.AbsoluteUri.EndsWith('/') ? uri.AbsoluteUri : uri.AbsoluteUri + "/";
            return new AcmeOptions { Plugin = Plugin, BaseUri = endpoint, Credential = credential };
        }

        public override void Show(IInputService input)
        {
            base.Show(input);
            Credential?.Show(input);
        }
    }

    // Apply the same migration when reading legacy renewals and when writing options
    // supplied directly by callers. The normal plugin converter handles PasswordSafe.
    internal record StoredAcmeOptions(string? Plugin, string? BaseUri, NetworkCredentialOptions? Credential);

    internal sealed class AcmeOptionsConverter(ProtectedStringFactory? protection) : JsonConverter<AcmeOptions>
    {
        public AcmeOptionsConverter() : this(null) { }

        private static JsonTypeInfo<StoredAcmeOptions> Metadata(JsonSerializerOptions options) =>
            (JsonTypeInfo<StoredAcmeOptions>)options.GetTypeInfo(typeof(StoredAcmeOptions));

        public override AcmeOptions Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
        {
            var data = JsonSerializer.Deserialize(ref reader, Metadata(options)) ?? throw new JsonException();
            return new AcmeOptions { Plugin = data.Plugin, BaseUri = data.BaseUri, Credential = data.Credential }
                .Normalize(protection, requireHttps: false);
        }

        public override void Write(Utf8JsonWriter writer, AcmeOptions value, JsonSerializerOptions options)
        {
            var safe = value.Normalize(protection, requireHttps: false);
            if (safe.Credential?.Password is { } password && (password.Error || protection == null))
            {
                throw new JsonException("Unable to protect the acme-dns password.");
            }
            JsonSerializer.Serialize(writer, new StoredAcmeOptions(safe.Plugin, safe.BaseUri, safe.Credential), Metadata(options));
        }
    }
}
