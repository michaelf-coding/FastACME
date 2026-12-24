using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;

namespace PKISharp.WACS.Configuration.Settings.Policy
{
    /// <summary>
    /// Settings enforced by the administrator with Group Policy. The subkeys
    /// and values in the registry have the names used in settings.json.
    /// </summary>
    internal sealed class PolicySettings
    {
        /// <summary>
        /// The settings, or null if no policy is configured
        /// </summary>
        public Settings? Settings { get; private init; }

        /// <summary>
        /// Full names of the settings that are enforced
        /// </summary>
        public List<string> Names { get; } = [];

        /// <summary>
        /// Full names of registry keys and values that are not a setting
        /// </summary>
        public List<string> Unknown { get; } = [];

        /// <summary>
        /// Read the policies that apply to this machine
        /// </summary>
        public static PolicySettings Load() =>
            OperatingSystem.IsWindows() && PolicyKey.ReadMachine() is { } key ? Parse(key) : new();

        /// <summary>
        /// Convert registry data to settings
        /// </summary>
        /// <param name="key"></param>
        /// <returns></returns>
        /// <exception cref="InvalidDataException">A value cannot be converted</exception>
        public static PolicySettings Parse(PolicyKey key)
        {
            var context = SettingsJson.Insensitive;
            var found = new PolicySettings();
            var document = found.Convert(key, context.Settings, context, "");
            if (found.Names.Count == 0)
            {
                return found;
            }
            var settings = document.Deserialize(context.Settings);
            var ret = new PolicySettings { Settings = settings == null ? null : Settings.Modernize(settings) };
            ret.Names.AddRange(found.Names);
            ret.Unknown.AddRange(found.Unknown);
            return ret;
        }

        private JsonObject Convert(PolicyKey key, JsonTypeInfo type, SettingsJson context, string prefix)
        {
            var ret = new JsonObject();
            var properties = type.Properties.ToDictionary(x => x.Name, StringComparer.OrdinalIgnoreCase);
            JsonTypeInfo? Section(JsonPropertyInfo property) =>
                context.GetTypeInfo(property.PropertyType) is { Kind: JsonTypeInfoKind.Object } section ? section : null;

            foreach (var (name, value) in key.Values)
            {
                if (properties.TryGetValue(name, out var property) && Section(property) == null)
                {
                    var fullName = prefix + property.Name;
                    ret[property.Name] = ConvertValue(fullName, value, property.PropertyType);
                    Names.Add(fullName);
                }
                else
                {
                    Unknown.Add(prefix + name);
                }
            }
            foreach (var (name, child) in key.Keys)
            {
                if (properties.TryGetValue(name, out var property) && Section(property) is { } section)
                {
                    ret[property.Name] = Convert(child, section, context, $"{prefix}{property.Name}.");
                }
                else
                {
                    Unknown.Add(prefix + name);
                }
            }
            return ret;
        }

        /// <summary>
        /// The error never contains the value, because it may be a secret
        /// </summary>
        private static JsonNode ConvertValue(string name, object? value, Type type)
        {
            type = Nullable.GetUnderlyingType(type) ?? type;
            var text = value switch
            {
                string s => s,
                int or long => System.Convert.ToString(value, CultureInfo.InvariantCulture),
                _ => null
            };
            JsonNode? ret = null;
            var expected = "text";
            if (type == typeof(string))
            {
                ret = value is string s ? JsonValue.Create(s) : null;
            }
            else if (type == typeof(bool))
            {
                expected = "1 or 0";
                ret = text?.Trim().ToLowerInvariant() switch
                {
                    "1" or "true" => JsonValue.Create(true),
                    "0" or "false" => JsonValue.Create(false),
                    _ => null
                };
            }
            else if (type == typeof(int))
            {
                expected = "a whole number";
                ret = int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var number) ? JsonValue.Create(number) : null;
            }
            else if (type == typeof(TimeSpan))
            {
                expected = "a time in the format hh:mm:ss";
                ret = value is string s && TimeSpan.TryParseExact(s.Trim(), "c", CultureInfo.InvariantCulture, out var time) ?
                    JsonValue.Create(time.ToString("c", CultureInfo.InvariantCulture)) : null;
            }
            else if (type == typeof(Uri))
            {
                expected = "an absolute address";
                ret = value is string s && Uri.TryCreate(s.Trim(), UriKind.Absolute, out var uri) ? JsonValue.Create(uri.OriginalString) : null;
            }
            else if (type.IsAssignableFrom(typeof(List<string>)))
            {
                expected = "a list of text values";
                var list = value switch
                {
                    string[] lines => lines,
                    string line => [line],
                    _ => null
                };
                ret = list == null ? null : new JsonArray([.. list.
                    Where(x => !string.IsNullOrWhiteSpace(x)).
                    Select(x => (JsonNode?)JsonValue.Create(x.Trim()))]);
            }
            return ret ?? throw new InvalidDataException($"The policy for setting {name} is not valid, expected {expected}.");
        }
    }
}
