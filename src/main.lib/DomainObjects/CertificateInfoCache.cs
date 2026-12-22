using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Services;
using System.Collections.Generic;
using System.IO;

namespace PKISharp.WACS.DomainObjects
{
    /// <summary>
    /// Special implementation of CertificateInfo which contains reference
    /// to a file in the cache
    /// </summary>
    public class CertificateInfoCache : ICertificateInfo
    {
        private readonly CertificateInfo _inner;

        /// <summary>
        /// Reconstruct the deployed leaf from the public DER snapshot kept
        /// while another certificate occupies the order's PFX path.
        /// </summary>
        internal CertificateInfoCache(FileInfo publicLeaf)
        {
            CacheFile = publicLeaf;
            using var stream = publicLeaf.OpenRead();
            var certificate = new X509CertificateParser().ReadCertificate(stream);
            var wrapper = PfxService.GetPfx(PfxProtectionMode.Default);
            // DER has no PKCS#12 friendly name. Leave OldCertFriendlyName empty.
            wrapper.Store.SetCertificateEntry(string.Empty, new(certificate));
            _inner = new CertificateInfo(wrapper);
        }

        /// <param name="file"></param>
        /// <param name="password"></param>
        public CertificateInfoCache(FileInfo file, string? password)  
        {
            CacheFile = file;

            using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read);
            var wrapper = PfxService.GetPfx(PfxProtectionMode.Default);
            wrapper.Store.Load(stream, password?.ToCharArray());
            _inner = new CertificateInfo(wrapper);
        }

        /// <summary>
        /// Location on disk
        /// </summary>
        public FileInfo CacheFile { get; private set; }

        public X509Certificate Leaf => _inner.Leaf;
        public IEnumerable<X509Certificate> Intermediates => _inner.Intermediates;
        public PfxWrapper Collection => _inner.Collection;
        public DnsIdentifier? CommonName => _inner.CommonName;
        public AsymmetricKeyParameter? PrivateKey => _inner.PrivateKey;
        public IEnumerable<Identifier> SanNames => _inner.SanNames;
        public string FriendlyName => _inner.FriendlyName;
        public string Thumbprint => _inner.Thumbprint;
        public X509Certificate? Root => _inner.Root;
        public byte[] GetHash() => _inner.GetHash();
    }
}
