// Modified by the FastACME project from simple-acme.
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    public class RegisterResponse
    {
        [JsonPropertyName("username")]
        public string UserName { get; set; } = "";
        [JsonPropertyName("password")]
        public string Password { get; set; } = "";
        [JsonPropertyName("fulldomain")]
        public string Fulldomain { get; set; } = "";
        [JsonPropertyName("subdomain")]
        public string Subdomain { get; set; } = "";

        internal static RegisterResponse Parse(string text)
        {
            var registration = JsonSerializer.Deserialize(text, AcmeJson.Default.RegisterResponse);
            if (registration == null || !Valid(registration.UserName) || !Valid(registration.Password) ||
                !Valid(registration.Subdomain) || !Valid(registration.Fulldomain))
            {
                throw new InvalidDataException("Invalid acme-dns registration.");
            }
            return registration;

            static bool Valid(string? value) => !string.IsNullOrWhiteSpace(value) && !value.Any(char.IsControl);
        }
    }
}
