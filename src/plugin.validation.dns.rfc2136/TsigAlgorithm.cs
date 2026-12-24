using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Security.Cryptography;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// Message authentication algorithm for signed DNS messages (RFC 8945)
    /// </summary>
    internal sealed class TsigAlgorithm
    {
        private readonly Func<byte[], byte[], byte[]> _hash;

        /// <summary>
        /// Name in the settings
        /// </summary>
        public string Name { get; }

        /// <summary>
        /// Name in DNS messages
        /// </summary>
        public string DnsName { get; }

        /// <summary>
        /// Length of the message authentication code in bytes
        /// </summary>
        public int Length { get; }

        /// <summary>
        /// Accepted for renewals that already use it, but not for new ones
        /// </summary>
        public bool Legacy { get; }

        private TsigAlgorithm(string name, string dnsName, int length, Func<byte[], byte[], byte[]> hash, bool legacy = false)
        {
            Name = name;
            DnsName = dnsName;
            Length = length;
            Legacy = legacy;
            _hash = hash;
        }

        public static readonly TsigAlgorithm Md5 = new("Md5", "hmac-md5.sig-alg.reg.int", 16, HMACMD5.HashData, true);
        public static readonly TsigAlgorithm Sha256 = new("Sha256", "hmac-sha256", 32, HMACSHA256.HashData);

        /// <summary>
        /// The names match those stored by earlier versions
        /// </summary>
        private static readonly TsigAlgorithm[] All = [
            Md5,
            new("Sha1", "hmac-sha1", 20, HMACSHA1.HashData, true),
            new("Sha224", "hmac-sha224", 28, Sha224, true),
            Sha256,
            new("Sha256_128", "hmac-sha256-128", 16, HMACSHA256.HashData),
            new("Sha384", "hmac-sha384", 48, HMACSHA384.HashData),
            new("Sha384_192", "hmac-sha384-192", 24, HMACSHA384.HashData),
            new("Sha512", "hmac-sha512", 64, HMACSHA512.HashData),
            new("Sha512_256", "hmac-sha512-256", 32, HMACSHA512.HashData)
        ];

        /// <summary>
        /// Names accepted for new renewals
        /// </summary>
        public static IEnumerable<string> Recommended => All.Where(x => !x.Legacy).Select(x => x.Name);

        /// <summary>
        /// Find an algorithm by its name in the settings or in DNS messages
        /// </summary>
        public static bool TryParse(string? input, [NotNullWhen(true)] out TsigAlgorithm? algorithm)
        {
            var name = input?.Trim().TrimEnd('.');
            algorithm = All.FirstOrDefault(x =>
                string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(x.DnsName, name, StringComparison.OrdinalIgnoreCase));
            return algorithm != null;
        }

        /// <summary>
        /// .NET has no implementation of SHA-224
        /// </summary>
        private static byte[] Sha224(byte[] key, byte[] data)
        {
            var hmac = new HMac(new Sha224Digest());
            hmac.Init(new KeyParameter(key));
            hmac.BlockUpdate(data, 0, data.Length);
            var ret = new byte[hmac.GetMacSize()];
            hmac.DoFinal(ret, 0);
            return ret;
        }

        /// <summary>
        /// Calculate the message authentication code
        /// </summary>
        public byte[] Sign(byte[] key, byte[] data) => _hash(key, data)[..Length];
    }
}
