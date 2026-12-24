using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO.Pem;
using Org.BouncyCastle.X509;
using System;
using System.IO;
using OpenSsl = Org.BouncyCastle.OpenSsl;

namespace PKISharp.WACS.Services
{
    public class PemService
    {
        /// <summary>
        /// Helper function for PEM encoding
        /// </summary>
        /// <param name="obj"></param>
        /// <returns></returns>
        public static string GetPem(object obj, string? password = null)
        {
            string pem;
            using (var tw = new StringWriter())
            {
                var pw = new OpenSsl.PemWriter(tw);
                if (string.IsNullOrEmpty(password))
                {
                    pw.WriteObject(obj);
                } 
                else
                {
                    pw.WriteObject(obj, "AES-256-CBC", password.ToCharArray(), new SecureRandom());
                }
                pem = tw.GetStringBuilder().ToString();
                tw.GetStringBuilder().Clear();
            }
            return pem;
        }

        /// <summary>
        /// Helper for content that's already byte encoded
        /// </summary>
        /// <param name="name"></param>
        /// <param name="content"></param>
        /// <returns></returns>
        public static string GetPem(string name, byte[] content) => GetPem(new PemObject(name, content));

        /// <summary>
        /// Helper function for reading PEM encoding
        /// </summary>
        /// <typeparam name="T"></typeparam>
        /// <param name="pem"></param>
        /// <returns></returns>
        public static T? ParsePem<T>(string pem) where T: class
        {
            using var tr = new StringReader(pem);
            var pr = new OpenSsl.PemReader(tr);
            return pr.ReadObject() as T;
        }

        /// <summary>
        /// Helper function for reading a private key with its public key
        /// </summary>
        /// <param name="pem"></param>
        /// <returns></returns>
        public static AsymmetricCipherKeyPair? ParseKeyPair(string pem) =>
            ParsePem<object>(pem) switch
            {
                AsymmetricCipherKeyPair pair => pair,
                // Stored as PKCS#8, which is not read back as a pair
                MLDsaPrivateKeyParameters key => new AsymmetricCipherKeyPair(key.GetPublicKey(), key),
                _ => null
            };

        /// <summary>
        /// Compare public keys by their encoding, because not every key type
        /// in BouncyCastle implements equality by value
        /// </summary>
        /// <param name="a"></param>
        /// <param name="b"></param>
        /// <returns></returns>
        public static bool PublicKeyEquals(AsymmetricKeyParameter a, AsymmetricKeyParameter b) =>
            Encode(a).SequenceEqual(Encode(b));

        private static ReadOnlySpan<byte> Encode(AsymmetricKeyParameter key) =>
            SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(key).GetDerEncoded();
    }
}
