using System;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PKISharp.WACS.Services.Serialization
{
    /// <summary>
    /// forces a re-calculation of the protected data according to current machine setting in EncryptConfig when
    /// writing the json for renewals and options for plugins
    /// </summary>
    public class ProtectedStringConverter(ISettings settings, ProtectedStringFactory factory) : JsonConverter<ProtectedString>
    {
        // Plugins use separate serializer contexts. Apply strict reads only during
        // the synchronous deserialization of the file being migrated.
        [ThreadStatic]
        private static bool _requireReadable;

        internal static T ReadForMigration<T>(Func<T> deserialize)
        {
            var previous = _requireReadable;
            try
            {
                _requireReadable = true;
                return deserialize();
            }
            finally
            {
                _requireReadable = previous;
            }
        }

        public override ProtectedString? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            var value = factory.Parse(reader.GetString() ?? "");
            if (_requireReadable && value.Error)
            {
                throw new JsonException("Cannot migrate an unreadable protected value.");
            }
            return value;
        }

        public override void Write(Utf8JsonWriter writer, ProtectedString value, JsonSerializerOptions options) => 
            writer.WriteStringValue(value?.DiskValue(settings.Security.EncryptConfig));
    }
}
