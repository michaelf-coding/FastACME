using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading.Tasks;
using System.Xml;
using System.Xml.Linq;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    /// <summary>
    /// The two DNS calls of the Arsys hosting API that the plugin needs. The API
    /// uses SOAP 1.1 with ISO-8859-1. It is described by the WSDL at
    /// https://api.servidoresdns.net:54321/hosting/api/soap/index.php?wsdl
    /// </summary>
    internal sealed class ArsysClient(HttpClient http, string apiKey)
    {
        private const string Endpoint = "https://api.servidoresdns.net:54321/hosting/api/soap/index.php";
        private static readonly XNamespace Soap = "http://schemas.xmlsoap.org/soap/envelope/";
        private static readonly XNamespace Xsi = "http://www.w3.org/2001/XMLSchema-instance";
        private static readonly XNamespace Xsd = "http://www.w3.org/2001/XMLSchema";

        /// <param name="domain">Registered domain, which is also the user name of the API key</param>
        internal Task CreateTxtRecord(string domain, string host, string value) =>
            Call("CreateDNSEntry", domain, host, value);

        /// <summary>
        /// Delete the TXT record with this exact value
        /// </summary>
        /// <param name="domain">Registered domain, which is also the user name of the API key</param>
        internal Task DeleteTxtRecord(string domain, string host, string value) =>
            Call("DeleteDNSEntry", domain, host, value);

        private async Task Call(string operation, string domain, string host, string value)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint)
            {
                Content = new ByteArrayContent(CreateEnvelope(operation, domain, host, value))
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("text/xml", Encoding.Latin1.WebName);
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.UTF8.GetBytes($"{domain}:{apiKey}")));
            request.Headers.TryAddWithoutValidation("SOAPAction", $"\"urn:{operation}#{operation}\"");
            using var response = await http.SendAsync(request);
            var reply = await ReadReply(response);

            var fault = reply?.Descendants(Soap + "Fault").FirstOrDefault();
            if (fault != null)
            {
                throw new InvalidOperationException($"Arsys refused {operation}: {Text(fault, "faultstring")}");
            }
            if (!response.IsSuccessStatusCode)
            {
                throw new HttpRequestException(
                    $"Arsys refused {operation} with status {(int)response.StatusCode}.", null, response.StatusCode);
            }
            var result = reply?.Descendants("return").FirstOrDefault()
                ?? throw new InvalidDataException($"Arsys returned an unreadable response to {operation}.");
            var code = Text(result, "errorCode");
            var message = Text(result, "errorMsg");
            if (message != "" || code is not ("" or "0") || Text(result, "res") is "false" or "0")
            {
                throw new InvalidOperationException($"Arsys did not confirm {operation}: {message} (code {code})");
            }
        }

        /// <summary>
        /// Value of a child element. The API marks values that it leaves out with xsi:nil.
        /// </summary>
        private static string Text(XElement parent, string name)
        {
            var element = parent.Element(name);
            return element == null || (string?)element.Attribute(Xsi + "nil") is "true" or "1" ? "" : element.Value.Trim();
        }

        internal static byte[] CreateEnvelope(string operation, string domain, string host, string value)
        {
            XNamespace ns = $"urn:{operation}WSDL";
            XElement Input(string name, string text) => new(name, new XAttribute(Xsi + "type", "xsd:string"), text);
            var envelope = new XElement(Soap + "Envelope",
                new XAttribute(XNamespace.Xmlns + "soap", Soap),
                new XAttribute(XNamespace.Xmlns + "xsi", Xsi),
                new XAttribute(XNamespace.Xmlns + "xsd", Xsd),
                new XElement(Soap + "Body",
                    new XAttribute(Soap + "encodingStyle", "http://schemas.xmlsoap.org/soap/encoding/"),
                    new XElement(ns + operation,
                        new XAttribute(XNamespace.Xmlns + "api", ns),
                        new XElement("input",
                            Input("domain", domain),
                            Input("dns", host),
                            Input("type", "txt"),
                            Input("value", value)))));
            using var stream = new MemoryStream();
            using (var writer = XmlWriter.Create(stream, new XmlWriterSettings { Encoding = Encoding.Latin1 }))
            {
                envelope.Save(writer);
            }
            return stream.ToArray();
        }

        private static async Task<XDocument?> ReadReply(HttpResponseMessage response)
        {
            try
            {
                using var stream = await response.Content.ReadAsStreamAsync();
                using var reader = XmlReader.Create(stream, new XmlReaderSettings
                {
                    DtdProcessing = DtdProcessing.Prohibit,
                    XmlResolver = null
                });
                return XDocument.Load(reader);
            }
            catch (XmlException)
            {
                // The caller reports the status, for example of a refused API key.
                return null;
            }
        }
    }
}
