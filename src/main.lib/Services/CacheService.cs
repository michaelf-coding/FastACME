// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Collector;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    /// <summary>
    /// Stores CSR, KEY and PFX files on disk for future reference
    /// by the program itself, e.g. to determine if there are changes 
    /// to the shape of the certificate, renewal is due or revokation
    /// </summary>
    internal class CacheService : ICacheService
    {
        private const string KeysPostfix = ".keys";
        private const string CsrPostFix = "-csr.pem";
        private const string PfxPostFix = "-temp.pfx";
        private const string PfxPostFixLegacy = "-cache.pfx";
        private static readonly StringComparer PathComparer = OperatingSystem.IsWindows()
            ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

        private readonly ILogService _log;
        private readonly ISettings _settings;
        private readonly DirectoryInfo _cache;
        private readonly ProtectedStringFactory _psFactory;
        private readonly IRenewalStoreBackend? _store;

        public CacheService(ILogService log, ISettings settingsService, ProtectedStringFactory psFactory, IRenewalStoreBackend? store = null)
        {
            _settings = settingsService;
            _log = log;
            _psFactory = psFactory;
            _store = store;
            _cache = new DirectoryInfo(settingsService.Cache.CachePath);
            if (settingsService.Valid)
            {
                CheckStaleFiles();
            }
        }

        /// <summary>
        /// List all files older than 120 days from the certificate
        /// cache, because that means that the certificates have been
        /// expired for 30 days. User might want to clean them up
        /// </summary>
        private void CheckStaleFiles()
        {
            // 398 day certificates: 
            // Last issue: March 14, 2026
            // Last expire: April 16, 2027
            // 30 days grace period: May 16, 2027 
            // Safest value until that date is 428 days (safe for everyone)

            // 200 day certificates: 
            // Last issue: March 14, 2027
            // Last expire: September 30, 2027
            // 30 days grace period: October 30, 2027
            // Safe value until that date is 230 days

            // 100 day certificates: 
            // Last issue: March 14, 2029
            // Last expire: June 22, 2029
            // 30 days grace period: July 22, 2029
            // Safe value until that date is 130 days

            // 47 day certificates: 
            // Forseeable future
            // Safe value from then is 77 days

            var safeValue = 428;
            var days = Math.Max(_settings.Cache.DeleteStaleFilesDays ?? safeValue, safeValue);
            var files = _cache.
                GetFiles().
                Where(x => x.LastWriteTime < DateTime.Now.AddDays(-days));
            var count = files.Count();
            if (count > 0)
            {
                if (_settings.Cache.DeleteStaleFiles)
                {
                    _log.Verbose("Deleting stale cache files...");
                    try
                    {
                        foreach (var file in files)
                        {
                            file.Delete();
                        }
                        _log.Information("Deleted {nr} files older than {days} days", count, days);
                    }
                    catch (Exception ex)
                    {
                        _log.Error(ex, "Error deleting stale files");
                    }
                }
                else
                {
                    _log.Warning("Found {nr} files older than {days} days in {cachePath}, " +
                        "enable Cache.DeleteStaleFiles in settings.json to automatically " +
                        "delete these on each run.", count, days, _cache.FullName);
                }
            }
        }

        private static IEnumerable<string> OrderNames(Renewal renewal) =>
            renewal.History.SelectMany(h => h.OrderResults).Select(o => o.Name).Append("main");

        // Keep the logical order name in history. Wildcards, IPv6 addresses
        // and long host names need a portable, bounded component on disk.
        private static string OrderComponent(string name) =>
            name.Length <= 96 && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')
                ? name
                : "~" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name.ToLowerInvariant())));

        private static IEnumerable<string> NamedOwners(Renewal renewal, IEnumerable<string> names)
        {
            foreach (var name in names.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                yield return $"{renewal.Id}-{OrderComponent(name)}";
                // Older clients on Unix could use the literal wildcard or IPv6 name.
                yield return $"{renewal.Id}-{name}";
            }
        }

        private static readonly string[] Suffixes = [KeysPostfix, CsrPostFix, PfxPostFix, CertificateSnapshot.PublicLeafSuffix];

        // Both cache keys and public certificate thumbprints have 40 hex characters.
        private static (string Owner, string Hash, string Suffix)? ParseHashedFile(string name)
        {
            const int hashLength = 40;
            var suffix = Suffixes.FirstOrDefault(s => name.EndsWith(s, StringComparison.Ordinal));
            if (suffix == null) { return null; }
            var delimiter = name.Length - suffix.Length - hashLength - 1;
            if (delimiter <= 0 || name[delimiter] != '-') { return null; }
            var hash = name[(delimiter + 1)..^suffix.Length];
            return hash.All(char.IsAsciiHexDigit) ? (name[..delimiter], hash, suffix) : null;
        }

        // v0 uses just the ID, v1/v2 add a hash, and v3+ include an order component.
        // Both IDs and order names can contain hyphens, so only accept known names.
        private IEnumerable<(FileInfo File, string Suffix, bool Named)> Files(Renewal renewal, string? order = null)
        {
            var id = renewal.Id;
            var names = order == null ? OrderNames(renewal) : [order];
            var owners = NamedOwners(renewal, names).Append(id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (_store != null)
            {
                // e.g. web/prod-main vs web-prod/main, or web/prod vs legacy web-prod.
                foreach (var other in _store.LoadedRenewals.Where(r =>
                    r.Id.StartsWith(id + "-", StringComparison.OrdinalIgnoreCase) ||
                    id.StartsWith(r.Id + "-", StringComparison.OrdinalIgnoreCase)))
                {
                    owners.Remove(other.Id);
                    owners.ExceptWith(NamedOwners(other, OrderNames(other)));
                }
                foreach (var other in _store.UnavailableIds)
                {
                    owners.RemoveWhere(x => x.Equals(other, StringComparison.OrdinalIgnoreCase) ||
                        x.StartsWith(other + "-", StringComparison.OrdinalIgnoreCase));
                }
            }

            foreach (var file in _cache.EnumerateFiles())
            {
                var name = file.Name;
                if (name == id + KeysPostfix) { yield return (file, KeysPostfix, false); }
                else if (name == id + PfxPostFixLegacy) { yield return (file, PfxPostFixLegacy, false); }
                else if (name == id + CsrPostFix) { yield return (file, CsrPostFix, false); }
                else if (name.StartsWith(id + "-", StringComparison.Ordinal) &&
                    ParseHashedFile(name) is { } parsed && owners.Contains(parsed.Owner))
                {
                    var named = parsed.Owner != id;
                    if (!named || parsed.Suffix != CertificateSnapshot.PublicLeafSuffix)
                    {
                        yield return (file, parsed.Suffix, named);
                    }
                }
            }
        }

        private void ClearCache(IEnumerable<FileInfo> files)
        {
            foreach (var f in files)
            {
                _log.Verbose("Deleting {file} from {folder}", f.Name, _cache.FullName);
                try
                {
                    f.Delete();
                    _infoCache.TryRemove(f.FullName, out _);
                }
                catch (Exception ex)
                {
                    _log.Warning(ex, "Error deleting {file} from {folder}", f.Name, _cache.FullName);
                }
            }
        }

        void ICacheService.Delete(Renewal renewal) =>
            ClearCache(Files(renewal).Select(x => x.File));

        void ICacheService.Delete(Renewal renewal, string order)
        {
            var files = Files(renewal, order).ToArray();
            var current = CertificateSnapshot.CurrentThumbprints(renewal.History, forInstallation: true);
            var retired = renewal.History.SelectMany(h => h.OrderResults)
                .Where(o => o.Success == true && string.Equals(o.Name, order, StringComparison.OrdinalIgnoreCase))
                .Select(o => o.Thumbprint).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
            retired.ExceptWith(current);

            // A leaf can be shared by multiple orders. Keep the public copy if
            // a remaining order depends on a PFX owned by the removed order.
            PreservePublicLeaves(renewal, files.Where(x => x.Named && x.Suffix == PfxPostFix).Select(x => x.File), current);
            ClearCache(files.Where(x => x.Named || (x.Suffix == CertificateSnapshot.PublicLeafSuffix &&
                ParseHashedFile(x.File.Name) is { } parsed && retired.Contains(parsed.Hash))).Select(x => x.File));
        }

        // Force key rotation after revocation, including legacy shared keys.
        void ICacheService.Revoke(Renewal renewal) =>
            ClearCache(Files(renewal).Where(x => x.Suffix == KeysPostfix).Select(x => x.File));

        /// <summary>
        /// Encrypt or decrypt the cached private keys
        /// </summary>
        public async Task Encrypt()
        {
            foreach (var f in _cache.EnumerateFiles($"*{KeysPostfix}"))
            {
                if (!FileTrust.Accept(f, _settings, _log))
                {
                    continue;
                }
                var x = _psFactory.Parse(File.ReadAllText(f.FullName));
                _log.Information("Rewriting {x}", f.Name);
                await f.SafeWrite(x.DiskValue(_settings.Security.EncryptConfig), ownerOnly: true);
            }
        }

        /// <summary>
        /// Find local certificate file based on naming conventions
        /// </summary>
        /// <param name="renewal"></param>
        /// <param name="postfix"></param>
        /// <param name="prefix"></param>
        /// <returns></returns>
        private string GetPath(Renewal renewal, string postfix, string prefix = "") =>
            Path.Combine(_cache.FullName, $"{prefix}{renewal.Id}{postfix}");

        /// <summary>
        /// Read from the disk cache, only returns exact match
        /// (i.e. the certificate could be used right away).
        /// </summary>
        /// <param name="renewal"></param>
        /// <returns></returns>
        public CertificateInfoCache? CachedInfo(Order order)
        {
            _log.Debug("Reading certificate cache");
            var cachedInfos = Certificates(order.Renewal, order.CacheKeyPart ?? "main").Select(x => x.Info).ToList();
            if (!cachedInfos.Any())
            {
                _log.Debug("No cache files found for renewal");
                return null;
            }

            var cacheVersion = MaxCacheKeyVersion;
            var fileCache = default(CertificateInfoCache);
            while (fileCache == null && cacheVersion > 0)
            {
                var fileName = GetPath(order.Renewal, $"-{PfxCacheKey(order, cacheVersion)}{PfxPostFix}");
                fileCache = cachedInfos.FirstOrDefault(x => PathComparer.Equals(x.CacheFile.FullName, fileName));
                if (fileCache == null)
                {
                    _log.Verbose("v{current} cache key not found, fall back to v{next}", cacheVersion, cacheVersion - 1);
                }
                cacheVersion--;
            }
            if (fileCache == null && !order.Renewal.UseProfileSpecificPfxCache)
            {
                var legacyFile = GetPath(order.Renewal, PfxPostFixLegacy);
                var candidate = cachedInfos.FirstOrDefault(x => PathComparer.Equals(x.CacheFile.FullName, legacyFile));
                if (candidate != null)
                {
                    if (Match(candidate, order.Target))
                    {
                        fileCache = candidate;
                    }
                    else
                    {
                        _log.Verbose("v0 cache found but not matched");
                    }
                }
                else
                {
                    _log.Debug("No cached certificate could be found");
                }
            }
            return fileCache != null && DeploymentHistory.WasRevoked(order.Renewal.History, fileCache.Thumbprint)
                ? null : fileCache;
        }

        private IEnumerable<(CertificateInfoCache Info, bool Named)> Certificates(Renewal renewal, string order)
        {
            var matches = Files(renewal, order).Where(x => x.Suffix is PfxPostFix or PfxPostFixLegacy);
            foreach (var match in matches)
            {
                if (!FileTrust.Accept(match.File, _settings, _log))
                {
                    continue;
                }
                CertificateInfoCache info;
                try
                {
                    info = FromCache(match.File, renewal.PfxPassword?.Value);
                }
                catch (Exception ex)
                {
                    _log.Warning(ex, "Unable to read {i} from certificate cache", match.File.Name);
                    continue;
                }
                yield return (info, match.Named);
            }
        }

        /// <summary>
        /// See if the information in the certificate matches
        /// that of the specified target. Used to figure out whether
        /// or not the cache is out of date.
        /// </summary>
        /// <param name="target"></param>
        /// <returns></returns>
        private static bool Match(CertificateInfoCache info, Target target)
        {
            var identifiers = target.GetIdentifiers();
            return info.CommonName == target.CommonName &&
                info.SanNames.Count() == identifiers.Count &&
                info.SanNames.All(identifiers.Contains);
        }

        /// <summary>
        /// Latest version of the cache key generation algorithm
        /// to make sure that future releases don't invalidate 
        /// the entire cache on upgrades.
        /// </summary>
        private const int MaxCacheKeyVersion = 5;

        // The profile affects certificate reuse, independently of the CSR and
        // private key. An empty profile requests the authority's default.
        private string PfxCacheKey(Order order, int version = MaxCacheKeyVersion) =>
            CacheKey(order, version, order.Renewal.UseProfileSpecificPfxCache
                ? order.Renewal.EffectiveProfile(_settings) ?? string.Empty : null);

        /// <summary>
        /// To check if it's possible to reuse a previously retrieved
        /// certificate we create a hash of its key properties and included
        /// that hash in the file name. If we get the same hash on a 
        /// subsequent run, it means it's safe to reuse (no relevant changes).
        /// </summary>
        /// <param name="renewal"></param>
        /// <param name="target"></param>
        /// <returns></returns>
        private static string CacheKey(Order order, int version = MaxCacheKeyVersion, string? profile = null)
        {
            // Check if we can reuse a cached certificate and/or order
            // based on currently active set of parameters and shape of 
            // the target.
            var cacheKeyBuilder = new StringBuilder();
            cacheKeyBuilder.Append(order.CacheKeyPart);
            _ = version > 1 ?
                cacheKeyBuilder.Append(order.Target.CommonName?.Host.Unicode) :
                cacheKeyBuilder.Append(order.Target.CommonName);
            cacheKeyBuilder.Append(string.Join(',', order.Target.GetIdentifiers().OrderBy(x => x).Select(x => x.Value.ToLower())));
            _ = order.Target.UserCsrBytes != null ?
                cacheKeyBuilder.Append(Convert.ToBase64String(order.Target.UserCsrBytes.ToArray())) :
                cacheKeyBuilder.Append('-');
            _ = order.Renewal.CsrPluginOptions != null ?
                cacheKeyBuilder.Append(JsonSerializer.Serialize(order.Renewal.CsrPluginOptions, WacsJson.Default.CsrPluginOptions)) :
                cacheKeyBuilder.Append('-');
            if (version > 3)
            {
                // Make SiteId part of the cache key so that we will 
                // detect moved bindings and re-run the installation
                // step accordingly.
                cacheKeyBuilder.Append(string.Join(',', order.Target.Parts.Select(p => p.SiteId ?? 0)));
            }
            if (profile != null)
            {
                cacheKeyBuilder.Append("|profile:").Append(profile);
            }
            var key = cacheKeyBuilder.ToString().SHA1();
            if (version > 2)
            {
                var name = order.CacheKeyPart ?? "main";
                // Do not build paths from unrepresentable legacy components.
                if (version >= 5 || name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                {
                    name = OrderComponent(name);
                }
                key = $"{name}-{key}";
            }
            return key;
        }

        /// <summary>
        /// Cache loading the .pfx file from disk and parsing the certificate
        /// this is a serious performance win in cases were lots of certificates
        /// are create from a single order.
        /// </summary>
        /// <param name="pfxFileInfo"></param>
        /// <param name="password"></param>
        /// <returns></returns>
        private CertificateInfoCache FromCache(FileInfo pfxFileInfo, string? password)
        {
            return _infoCache.AddOrUpdate(pfxFileInfo.FullName,
                _ => new CertificateInfoCache(pfxFileInfo, password),
                (_, previous) => previous.CacheFile.LastWriteTimeUtc == pfxFileInfo.LastWriteTimeUtc
                    ? previous : new CertificateInfoCache(pfxFileInfo, password));
        }

        private readonly ConcurrentDictionary<string, CertificateInfoCache> _infoCache = new(PathComparer);

        /// <summary>
        /// Path where the private key may be stored
        /// for reuse when the --reuseprivatekey option
        /// is in effect
        /// </summary>
        /// <param name="order"></param>
        /// <returns></returns>
        public FileInfo Key(Order order)
        {
            // Backwards compatible with existing keys, which are not split per order yet.
            var keyFile = new FileInfo(GetPath(order.Renewal, KeysPostfix));
            var cacheKeyVersion = 1;
            while (!keyFile.Exists && cacheKeyVersion <= MaxCacheKeyVersion)
            {
                keyFile = new FileInfo(GetPath(order.Renewal, $"-{CacheKey(order, cacheKeyVersion)}{KeysPostfix}"));
                cacheKeyVersion++;
            }
            return keyFile;
        }

        private static string CsrPath(ISettings settings, Order order, int version) =>
            Path.Combine(settings.Cache.CachePath, $"{order.Renewal.Id}-{CacheKey(order, version)}{CsrPostFix}");

        internal static string CsrPath(ISettings settings, Order order)
        {
            var path = CsrPath(settings, order, MaxCacheKeyVersion);
            if (File.Exists(path)) { return path; }
            var legacy = CsrPath(settings, order, 4);
            return File.Exists(legacy) ? legacy : path;
        }

        /// <summary>
        /// Save CSR to the cache
        /// </summary>
        /// <param name="order"></param>
        /// <param name="csr"></param>
        /// <returns></returns>
        public async Task StoreCsr(Order order, string csr)
        {
            var csrPath = new FileInfo(CsrPath(_settings, order, MaxCacheKeyVersion));
            FileTrust.PrepareWrite(csrPath, _settings, _log);
            await csrPath.SafeWrite(csr, ownerOnly: true);
            ClearCache(Files(order.Renewal, order.CacheKeyPart ?? "main")
                .Where(x => x.Named && x.Suffix == CsrPostFix && !PathComparer.Equals(x.File.FullName, csrPath.FullName))
                .Select(x => x.File));
            _log.Debug("CSR stored at {path} in certificate cache folder {folder}",
                csrPath.Name,
                csrPath.Directory?.FullName);
        }

        /// <summary>
        /// Save PFX to the cache
        /// </summary>
        /// <param name="order"></param>
        /// <param name="pfx"></param>
        /// <returns></returns>
        public async Task<ICertificateInfo> StorePfx(Order order, CertificateOption option)
        {
            var path = GetPath(order.Renewal, $"-{PfxCacheKey(order)}{PfxPostFix}");
            var previous = Files(order.Renewal, order.CacheKeyPart ?? "main")
                .Where(x => order.CacheKeyPart == null
                    ? PathComparer.Equals(x.File.FullName, path) || x.Suffix == PfxPostFixLegacy
                    : x.Named && x.Suffix == PfxPostFix)
                .Select(x => x.File).ToArray();
            if (previous.Length != 0)
            {
                PreserveInstalledLeaves(order.Renewal, previous);
            }

            var save = option.WithPrivateKey;
            if (_settings.Cache.ReuseDays <= 0)
            {
                save = option.WithoutPrivateKey;
            }

            FileTrust.PrepareWrite(new FileInfo(path), _settings, _log);
            var cache = await save.PfxSave(path, order.Renewal.PfxPassword?.Value);
            _infoCache.TryRemove(cache.FullName, out _);
            ClearCache(previous.Where(file => !PathComparer.Equals(file.FullName, cache.FullName)));
        
            if (_settings.Cache.ReuseDays <= 0)
            {
                return option.WithPrivateKey;
            }

            // Read back from cache, since we know it contains the private key
            // but now will also be an instance of CertificateInfoCache instead
            // of another implementation of ICertificateInfo. This helps it gain
            // some properties that can be used by the script installation plugin
            _log.Debug("Certificate written to cache file {path} in certificate cache folder {folder}. " +
                "Eligible for reuse for up to {x} day(s) unless due for replacement or --nocache is used.",
                cache.Name,
                cache.Directory?.FullName,
                _settings.Cache.ReuseDays);
            return FromCache(cache, order.Renewal.PfxPassword?.Value);
        }

        private void PreserveInstalledLeaves(Renewal renewal, FileInfo[] previous)
        {
            HashSet<string> current;
            try
            {
                current = CertificateSnapshot.CurrentThumbprints(renewal.History, forInstallation: true);
            }
            catch (InvalidDataException ex)
            {
                _log.Warning(ex, "Unable to identify installed certificates from renewal history");
                return;
            }
            // Retire superseded leaves on the next replacement.
            var suffix = CertificateSnapshot.PublicLeafSuffix;
            ClearCache(_cache.EnumerateFiles($"*{suffix}").Where(f =>
                ParseHashedFile(f.Name) is { } parsed && parsed.Owner == renewal.Id && !current.Contains(parsed.Hash)));
            PreservePublicLeaves(renewal, previous, current);
        }

        private void PreservePublicLeaves(Renewal renewal, IEnumerable<FileInfo> previous, HashSet<string> current)
        {
            if (current.Count == 0) { return; }

            // Installation follows cache replacement. Keep only public DER from
            // successful orders, so a failed retry cannot displace the last success.
            var error = CertificateSnapshot.ReadMatches(previous, renewal.PfxPassword?.Value, current, cert =>
            {
                var path = GetPath(renewal, $"-{cert.Thumbprint}{CertificateSnapshot.PublicLeafSuffix}");
                var temp = Path.Combine(_cache.FullName, Path.GetRandomFileName());
                try
                {
                    using (var stream = FileInfoExtensions.CreateFile(temp, ownerOnly: true))
                    {
                        stream.Write(cert.RawDataMemory.Span);
                    }
                    File.Move(temp, path, overwrite: true);
                }
                finally
                {
                    File.Delete(temp);
                }
            });
            if (error != null && current.Count != 0)
            {
                _log.Warning(error, "Unable to read a previous certificate for the renewal snapshot");
            }
        }

        /// <summary>
        /// Get certificate for a specific order
        /// </summary>
        /// <param name="renewal"></param>
        /// <param name="order"></param>
        /// <returns></returns>
        public CertificateInfoCache? PreviousInfo(Renewal renewal, string order) =>
            FindPrevious(renewal, order, DeploymentHistory.Current(renewal.History, order));

        public CertificateInfoCache? PreviousForInstallation(Renewal renewal, string order) =>
            FindPrevious(renewal, order, DeploymentHistory.Current(renewal.History, order, forInstallation: true));

        private CertificateInfoCache? FindPrevious(Renewal renewal, string order, string? thumbprint)
        {
            var matches = Certificates(renewal, order).OrderByDescending(x => x.Info.Leaf.NotBefore).ToList();
            if (thumbprint == null)
            {
                // Legacy caches can predate order history. A missing, revoked or
                // failed order must never be inferred to be installed from a file.
                if (renewal.History.SelectMany(h => h.OrderResults).Any(o =>
                    string.Equals(o.Name, order, StringComparison.OrdinalIgnoreCase)))
                {
                    return null;
                }
                var named = matches.FirstOrDefault(x => x.Named).Info;
                if (named != null) { return named; }
                return matches.Count == 1 && order == "main" && OrderNames(renewal).All(n => n == "main")
                    ? matches[0].Info : null;
            }

            var installed = matches.FirstOrDefault(x => x.Info.Thumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase)).Info;

            // Issuance replaces the PFX before installation. A failed replacement
            // may leave the last successful certificate only in the public cache.
            if (matches.FirstOrDefault(x => x.Named).Info is { } pending &&
                !matches.Any(x => x.Named && x.Info.Thumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase)))
            {
                _log.Warning("Order {order} has cached certificate {cached} but last deployed {installed}. Check the active bindings.",
                    order, pending.Thumbprint, thumbprint);
            }
            if (installed != null) { return installed; }
            var snapshotName = $"{renewal.Id}-{thumbprint}{CertificateSnapshot.PublicLeafSuffix}";
            var snapshot = Files(renewal, order).FirstOrDefault(x => x.Suffix == CertificateSnapshot.PublicLeafSuffix &&
                x.File.Name.Equals(snapshotName, StringComparison.OrdinalIgnoreCase)).File;
            if (snapshot != null)
            {
                try
                {
                    CertificateSnapshot.RequireRegularPath(snapshot);
                    var leaf = new CertificateInfoCache(snapshot);
                    if (leaf.Thumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase)) { return leaf; }
                }
                catch (Exception ex)
                {
                    _log.Warning(ex, "Unable to read {file} from certificate cache", snapshot.Name);
                }
            }
            _log.Warning("The last deployed certificate {thumbprint} for order {order} is missing or unreadable", thumbprint, order);
            return null;
        }
    }
}
