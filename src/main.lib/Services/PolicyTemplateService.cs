#if PLUGGABLE
using Autofac;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Policy;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace PKISharp.WACS.Services
{
    /// <summary>
    /// Generates the administrative templates for the Group Policy editor
    /// from the metadata of the settings.
    /// </summary>
    internal static partial class PolicyTemplateService
    {
        internal const string DefinitionsFile = "FastACME.admx";
        internal const string ResourcesFile = "FastACME.adml";
        private const string Language = "en-US";
        private const string RootCategory = "FastACME";
        private const string SupportedOn = "SUPPORTED_FastACME";
        private static readonly XNamespace Ns = "http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions";

        /// <summary>
        /// Write both files to the working directory
        /// </summary>
        internal static void Write()
        {
            var (definitions, resources) = Generate();
            _ = Directory.CreateDirectory(Language);
            File.WriteAllText(DefinitionsFile, definitions);
            File.WriteAllText(Path.Combine(Language, ResourcesFile), resources);
        }

        internal static (string Definitions, string Resources) Generate()
        {
            var categories = new XElement(Ns + "categories", Category(RootCategory, null));
            var policies = new XElement(Ns + "policies");
            var strings = new XElement(Ns + "stringTable",
                Text(RootCategory, "FastACME"),
                Text(SupportedOn, "FastACME with support for Group Policy"));
            var presentations = new XElement(Ns + "presentationTable");
            AddSection(typeof(Settings), []);

            var definitions = new XElement(Ns + "policyDefinitions",
                new XAttribute("revision", "1.0"),
                new XAttribute("schemaVersion", "1.0"),
                new XElement(Ns + "policyNamespaces",
                    new XElement(Ns + "target",
                        new XAttribute("prefix", "fastacme"),
                        new XAttribute("namespace", "FastACME.Policies"))),
                new XElement(Ns + "resources", new XAttribute("minRequiredRevision", "1.0")),
                new XElement(Ns + "supportedOn",
                    new XElement(Ns + "definitions",
                        new XElement(Ns + "definition",
                            new XAttribute("name", SupportedOn),
                            new XAttribute("displayName", $"$(string.{SupportedOn})")))),
                categories,
                policies);
            var resources = new XElement(Ns + "policyDefinitionResources",
                new XAttribute("revision", "1.0"),
                new XAttribute("schemaVersion", "1.0"),
                new XElement(Ns + "displayName", "FastACME"),
                new XElement(Ns + "description", "Settings of the FastACME certificate client"),
                new XElement(Ns + "resources", strings, presentations));
            return (Serialize(definitions), Serialize(resources));

            void AddSection(Type type, string[] path)
            {
                foreach (var member in type.GetProperties(BindingFlags.Public | BindingFlags.Instance))
                {
                    var meta = member.GetCustomAttribute<SettingsValueAttribute>();
                    if (meta?.Hidden == true)
                    {
                        continue;
                    }
                    string[] memberPath = [.. path, member.Name];
                    if (member.PropertyType.IsInNamespace("PKISharp"))
                    {
                        var id = string.Join("_", memberPath);
                        categories.Add(Category(id, path.Length == 0 ? RootCategory : string.Join("_", path)));
                        strings.Add(Text(id, member.Name));
                        AddSection(member.PropertyType, memberPath);
                    }
                    else
                    {
                        AddPolicy(member, meta, path);
                    }
                }
            }

            void AddPolicy(PropertyInfo member, SettingsValueAttribute? meta, string[] path)
            {
                var id = string.Join("_", [.. path, member.Name]);
                var name = string.Join(".", [.. path, member.Name]);
                var type = Nullable.GetUnderlyingType(member.PropertyType) ?? member.PropertyType;
                var policy = new XElement(Ns + "policy",
                    new XAttribute("name", id),
                    new XAttribute("class", "Machine"),
                    new XAttribute("displayName", $"$(string.{id})"),
                    new XAttribute("explainText", $"$(string.{id}_Help)"),
                    new XAttribute("key", string.Join('\\', [PolicyKey.Path, .. path])));
                var common = new XElement[] {
                    new(Ns + "parentCategory", new XAttribute("ref", string.Join("_", path))),
                    new(Ns + "supportedOn", new XAttribute("ref", SupportedOn))
                };
                if (type == typeof(bool))
                {
                    policy.Add(
                        new XAttribute("valueName", member.Name),
                        common,
                        new XElement(Ns + "enabledValue", Number(1)),
                        new XElement(Ns + "disabledValue", Number(0)));
                }
                else
                {
                    var (element, control) = Input(type, member.Name);
                    policy.Add(
                        new XAttribute("presentation", $"$(presentation.{id})"),
                        common,
                        new XElement(Ns + "elements", element));
                    presentations.Add(new XElement(Ns + "presentation", new XAttribute("id", id), control));
                }
                policies.Add(policy);
                strings.Add(Text(id, name), Text($"{id}_Help", Explain(type, meta)));
            }
        }

        /// <summary>
        /// Data element and the matching control in the policy editor
        /// </summary>
        private static (XElement Element, XElement[] Control) Input(Type type, string name)
        {
            var refId = new XAttribute("refId", name);
            XElement Element(string kind, params object[] content) =>
                new(Ns + kind, new XAttribute("id", name), new XAttribute("valueName", name), content);

            if (type == typeof(int))
            {
                return (
                    Element("decimal", new XAttribute("required", true), new XAttribute("minValue", 0), new XAttribute("maxValue", int.MaxValue)),
                    [new XElement(Ns + "decimalTextBox", refId, new XAttribute("defaultValue", 0), name)]);
            }
            if (type.IsAssignableFrom(typeof(List<string>)))
            {
                return (
                    Element("multiText", new XAttribute("maxLength", 8192)),
                    [new XElement(Ns + "text", $"{name}, one per line"), new XElement(Ns + "multiTextBox", refId)]);
            }
            if (type == typeof(string) || type == typeof(Uri) || type == typeof(TimeSpan))
            {
                return (
                    Element("text", new XAttribute("required", type != typeof(string)), new XAttribute("maxLength", 8192)),
                    [new XElement(Ns + "textBox", refId, new XElement(Ns + "label", name))]);
            }
            throw new NotImplementedException($"No policy control for {type}");
        }

        private static string Explain(Type type, SettingsValueAttribute? meta)
        {
            var ret = new List<string?> { meta?.Description };
            if (type == typeof(TimeSpan))
            {
                ret.Add("Format: hh:mm:ss, or d.hh:mm:ss for more than a day.");
            }
            if (!string.IsNullOrWhiteSpace(meta?.Default))
            {
                ret.Add($"Default: {meta.Default}");
            }
            ret.Add(meta?.DefaultExtra);
            ret.Add(string.IsNullOrWhiteSpace(meta?.NullBehaviour) ? null : $"Without a value: {meta.NullBehaviour}");
            ret.Add(meta?.Tip);
            ret.Add(meta?.Warning);
            if (meta?.SubType == "secret")
            {
                ret.Add("All users of the computer can read policy values. Enter a reference such as vault://json/name instead of the secret itself.");
            }
            ret.Add(type == typeof(bool)
                ? "Enabled sets this to true and Disabled sets it to false on all computers in scope. Not Configured uses the value from settings.json."
                : "Enabled applies this value to all computers in scope, before settings.json and the settings of a renewal. Disabled and Not Configured use the value from settings.json.");
            return string.Join("\n\n", ret.Where(x => !string.IsNullOrWhiteSpace(x)).Select(x => Plain(x!)));
        }

        /// <summary>
        /// The policy editor shows plain text only
        /// </summary>
        private static string Plain(string input)
        {
            input = RowRegex().Replace(CellRegex().Replace(input, ": "), "\n");
            var lines = MarkupRegex().Replace(input, "").Replace("\r", "").Split('\n').Select(x => x.Trim());
            return BlankLinesRegex().Replace(string.Join("\n", lines), "\n\n").Trim();
        }

        private static XElement Category(string id, string? parent) =>
            new(Ns + "category",
                new XAttribute("name", id),
                new XAttribute("displayName", $"$(string.{id})"),
                parent == null ? null : new XElement(Ns + "parentCategory", new XAttribute("ref", parent)));

        private static XElement Text(string id, string value) =>
            new(Ns + "string", new XAttribute("id", id), value);

        private static XElement Number(int value) =>
            new(Ns + "decimal", new XAttribute("value", value));

        private static string Serialize(XElement root)
        {
            using var ret = new Utf8Writer();
            using (var xml = XmlWriter.Create(ret, new XmlWriterSettings { Indent = true, NewLineChars = "\n" }))
            {
                root.Save(xml);
            }
            return ret.ToString() + "\n";
        }

        private sealed class Utf8Writer : StringWriter
        {
            public override Encoding Encoding => Encoding.UTF8;
        }

        [GeneratedRegex("\n{3,}")]
        private static partial Regex BlankLinesRegex();

        [GeneratedRegex("</t[dh]>\\s*(?=<t[dh])")]
        private static partial Regex CellRegex();

        [GeneratedRegex("</?(tr|li|table|div|p|br)[^>]*>")]
        private static partial Regex RowRegex();

        [GeneratedRegex("</?[a-zA-Z][^>]*>|`")]
        private static partial Regex MarkupRegex();
    }
}
#endif
