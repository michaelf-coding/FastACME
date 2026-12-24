using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;

namespace PKISharp.WACS.Plugins.Azure.Common
{
    /// <summary>
    /// Certificate to sign in to Entra ID
    /// </summary>
    internal static class AzureClientCertificate
    {
        /// <summary>
        /// Load the certificate with its private key
        /// </summary>
        /// <param name="source">Path to a file or thumbprint</param>
        /// <param name="password">Password of the file</param>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        public static X509Certificate2 Load(string source, string? password)
        {
            source = source.Trim();
            var ret = File.Exists(source) ? FromFile(source, password) : FromStore(source);
            if (!ret.HasPrivateKey)
            {
                ret.Dispose();
                throw new InvalidOperationException("The certificate for Azure has no private key.");
            }
            return ret;
        }

        private static X509Certificate2 FromFile(string path, string? password)
        {
            if (X509Certificate2.GetCertContentType(path) == X509ContentType.Pkcs12)
            {
                return X509CertificateLoader.LoadPkcs12FromFile(path, password, X509KeyStorageFlags.EphemeralKeySet);
            }
            return string.IsNullOrEmpty(password) ?
                X509Certificate2.CreateFromPemFile(path) :
                X509Certificate2.CreateFromEncryptedPemFile(path, password);
        }

        private static X509Certificate2 FromStore(string source)
        {
            // Thumbprints copied from the Windows user interface may contain
            // spaces and an invisible character.
            var thumbprint = string.Concat(source.Where(char.IsAsciiHexDigit));
            var isThumbprint = thumbprint.Length == 40 && source.All(c => c > 127 || c == ' ' || char.IsAsciiHexDigit(c));
            if (OperatingSystem.IsWindows() && isThumbprint)
            {
                foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
                {
                    using var store = new X509Store(StoreName.My, location);
                    store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                    var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
                    if (found.Count > 0)
                    {
                        return found[0];
                    }
                }
            }
            throw new InvalidOperationException($"The certificate for Azure was not found: {source}");
        }
    }
}
