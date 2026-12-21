using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Encryption;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PKISharp.WACS.Collector;

/// <summary>
/// Read the current successful orders without initializing renewal plugins,
/// checking write access, cleaning the cache or opening a certificate store.
/// </summary>
public static class CertificateSnapshot
{
    private const string RenewalSuffix = ".renewal.json";
    internal const string PublicLeafSuffix = "-snapshot.cer";
    private static readonly Pkcs12LoaderLimits PublicOnly = new() { IgnorePrivateKeys = true };

    public static IReadOnlyList<CertificateStatus> Read(string? overrideRoot = null, bool allowMissing = false)
    {
        if (overrideRoot != null)
        {
            return ReadDirectory(overrideRoot, Path.Combine(overrideRoot, "Certificates"));
        }

        var settings = new FileInfo(Path.Combine(VersionService.SettingsPath, "settings.json"));
        var template = VersionService.DotNetTool
            ? OperatingSystem.IsWindows() ? "settings.json" : "settings.linux.json"
            : "settings_default.json";
        var global = OptionalSettings(settings) ?? Settings.Load(new FileInfo(Path.Combine(VersionService.ResourcePath, template)));
        return ReadConfigured(global, allowMissing);
    }

    internal static IReadOnlyList<CertificateStatus> ReadConfigured(Settings global, bool allowMissing = false)
    {
        var settings = new InheritSettings(global);
        settings.BaseUri = SettingsService.ChooseBaseUri(settings, new MainArguments());
        // A new pairing can precede the first invocation of FastACME. Once
        // enrolled a missing endpoint directory must never clear a report.
        try { RequireRegularPath(new DirectoryInfo(settings.Client.ConfigurationPath)); }
        catch (FileNotFoundException) when (allowMissing) { return []; }
        catch (DirectoryNotFoundException) when (allowMissing) { return []; }
        var server = OptionalSettings(new FileInfo(Path.Combine(settings.Client.ConfigurationPath, "settings.json")));
        settings = settings.MergeTyped(server, settings.BaseUri);
        return ReadDirectory(settings.Client.ConfigurationPath, settings.Cache.CachePath);
    }

    private static Settings? OptionalSettings(FileInfo file)
    {
        try
        {
            RequireRegularPath(file);
            return Settings.Load(file);
        }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
    }

    private static IReadOnlyList<CertificateStatus> ReadDirectory(string rootPath, string cachePath)
    {
        var root = new DirectoryInfo(rootPath);
        RequireRegularPath(root);
        var rules = SnapshotRule.Load(root);
        var results = new List<CertificateStatus>();
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        FileInfo[]? cache = null;
        foreach (var file in RenewalFiles(root))
        {
            using var stream = file.OpenRead();
            var renewal = JsonSerializer.Deserialize(stream, SnapshotJson.Default.SnapshotRenewal);
            if (renewal == null || string.IsNullOrWhiteSpace(renewal.Id) ||
                renewal.Id != file.Name[..^RenewalSuffix.Length] || !ids.Add(renewal.Id) || renewal.History == null)
            {
                throw new InvalidDataException("Invalid or duplicate renewal.");
            }

            var remaining = CurrentThumbprints(renewal.History);
            if (remaining.Count == 0)
            {
                continue;
            }

            cache ??= CacheFiles(new DirectoryInfo(cachePath));
            var prefix = renewal.Id + "-";
            var password = DecodePassword(renewal.PfxPasswordProtected);
            try
            {
                var candidates = cache.Where(f => f.Name.StartsWith(prefix, StringComparison.Ordinal));
                var last = LatestResult(renewal.History);
                var error = ReadMatches(candidates, password, remaining,
                    cert => AddCertificate(results, cert, rules, renewal.ValidationPluginOptions, renewal.Id, last));
                if (remaining.Count != 0)
                {
                    throw new InvalidDataException("A current certificate is missing or unreadable in the FastACME cache.", error);
                }
            }
            finally
            {
                Array.Clear(password);
            }
        }

        return [.. results.OrderBy(x => x.Website, StringComparer.Ordinal).ThenBy(x => x.ExpiresAt)];
    }

    internal static Exception? ReadMatches(IEnumerable<FileInfo> candidates, ReadOnlySpan<char> password,
        HashSet<string> remaining, Action<X509Certificate2> matched)
    {
        Exception? error = null;
        foreach (var file in candidates)
        {
            X509Certificate2Collection certificates;
            try
            {
                RequireRegularPath(file);
                certificates = file.Name.EndsWith(PublicLeafSuffix, StringComparison.OrdinalIgnoreCase)
                    ? new X509Certificate2Collection(X509CertificateLoader.LoadCertificateFromFile(file.FullName))
                    : X509CertificateLoader.LoadPkcs12CollectionFromFile(
                        file.FullName, password, X509KeyStorageFlags.EphemeralKeySet, PublicOnly);
            }
            catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
            {
                // Prefixes can overlap. A candidate may belong to another renewal with a different password.
                error ??= ex;
                continue;
            }
            try
            {
                foreach (var cert in certificates)
                {
                    if (remaining.Remove(cert.Thumbprint))
                    {
                        matched(cert);
                    }
                }
            }
            finally
            {
                foreach (var cert in certificates)
                {
                    cert.Dispose();
                }
            }
            if (remaining.Count == 0) { break; }
        }
        return error;
    }

    private static FileInfo[] CacheFiles(DirectoryInfo directory)
    {
        RequireRegularPath(directory);
        return [.. directory.EnumerateFiles().Where(f =>
            f.Name.EndsWith("-temp.pfx", StringComparison.OrdinalIgnoreCase) ||
            f.Name.EndsWith("-cache.pfx", StringComparison.OrdinalIgnoreCase) ||
            f.Name.EndsWith(PublicLeafSuffix, StringComparison.OrdinalIgnoreCase))];
    }

    private static IEnumerable<FileInfo> RenewalFiles(DirectoryInfo directory)
    {
        foreach (var item in directory.EnumerateFileSystemInfos())
        {
            if (item is DirectoryInfo subdirectory)
            {
                RequireRegularPath(item);
                foreach (var file in RenewalFiles(subdirectory))
                {
                    yield return file;
                }
            }
            else if (item is FileInfo file && file.Name.EndsWith(RenewalSuffix, StringComparison.OrdinalIgnoreCase))
            {
                RequireRegularPath(file);
                yield return file;
            }
        }
    }

    internal static void RequireRegularPath(FileSystemInfo item)
    {
        if ((File.GetAttributes(item.FullName) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidDataException("Linked files and directories cannot be used for a certificate snapshot.");
        }
    }

    internal static HashSet<string> CurrentThumbprints(List<RenewResult> history)
    {
        var orders = new Dictionary<string, string?[]>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in history.OrderBy(h => h.Date))
        {
            if ((entry.OrderResultsJson == null && entry.Success == null) ||
                (entry.OrderResultsJson is { Count: 0 } && entry.Success == true))
            {
                throw new InvalidDataException("Incomplete renewal history.");
            }
            if (entry.OrderResultsJson == null && entry.Success == true)
            {
                // Legacy history replaced all orders at once and stored only a list of fingerprints.
                orders.Clear();
                orders.Add("main", [entry.Thumbprints.FirstOrDefault()]);
                if (entry.Thumbprints.Count > 1)
                {
                    orders.Add("legacy", [.. entry.Thumbprints.Skip(1)]);
                }
                continue;
            }
            foreach (var order in entry.OrderResults)
            {
                if (string.IsNullOrWhiteSpace(order.Name))
                {
                    throw new InvalidDataException("Missing order name.");
                }
                if (order.Missing == true || order.Revoked == true)
                {
                    orders.Remove(order.Name);
                }
                else if (order.Success == true)
                {
                    // An order may succeed while a sibling fails. A failed retry
                    // must not replace the last successfully installed certificate.
                    orders[order.Name] = [order.Thumbprint];
                }
                else if (entry.Success == true)
                {
                    throw new InvalidDataException("Incomplete order history.");
                }
            }
        }
        return new HashSet<string>(orders.Values.SelectMany(x => x).Select(x => !string.IsNullOrWhiteSpace(x)
            ? x : throw new InvalidDataException("A successful order has no fingerprint.")), StringComparer.OrdinalIgnoreCase);
    }

    // Only decode the local cache password. Never instantiate a secret provider
    // or decrypt any of the other fields in the renewal file.
    private static char[] DecodePassword(string? value)
    {
        if (value == null) { return []; }
        if (value.StartsWith("clear-", StringComparison.Ordinal)) { return value[6..].ToCharArray(); }

        byte[] bytes;
        if (value.StartsWith("enc-", StringComparison.Ordinal))
        {
            if (!OperatingSystem.IsWindows()) { throw new InvalidDataException("Unsupported cache protection."); }
            bytes = new DpApiProtector().Unprotect(Convert.FromBase64String(value[4..]));
        }
        else
        {
            bytes = Convert.FromBase64String(value);
        }
        try { return Encoding.UTF8.GetChars(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    /// <summary>
    /// The latest run of a renewal that recorded a result, as FastACME shows it in the renewal list.
    /// Runs without a result, such as a successful revocation, are skipped.
    /// </summary>
    internal static LastRenewal? LatestResult(List<RenewResult> history)
    {
        var runs = history.Where(h => h.Success != null).OrderBy(h => h.Date).ToList();
        if (runs.Count == 0)
        {
            return null;
        }
        var latest = runs[^1];
        var at = latest.Date.Kind switch
        {
            DateTimeKind.Local => new DateTimeOffset(latest.Date.ToUniversalTime()),
            _ => new DateTimeOffset(DateTime.SpecifyKind(latest.Date, DateTimeKind.Utc))
        };
        if (latest.Success == true)
        {
            return new LastRenewal(at, LastRenewal.Succeeded, 0);
        }
        var failures = 0;
        for (var i = runs.Count - 1; i >= 0 && runs[i].Success == false && failures < LastRenewal.MaxFailures; i--)
        {
            failures++;
        }
        return new LastRenewal(at, LastRenewal.Failed, failures);
    }

    private static void AddCertificate(List<CertificateStatus> results, X509Certificate2 cert,
        SnapshotRule[] rules, SnapshotValidation? local, string renewalId, LastRenewal? last)
    {
        var san = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>().SingleOrDefault();
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (san != null)
        {
            hosts.UnionWith(san.EnumerateDnsNames());
            hosts.UnionWith(san.EnumerateIPAddresses().Select(ip => ip.ToString()));
        }
        else
        {
            hosts.Add(cert.GetNameInfo(X509NameType.DnsName, false));
        }
        if (hosts.Count == 0 || results.Count + hosts.Count > 4096)
        {
            throw new InvalidDataException("Missing certificate hosts or exceeded collector capacity.");
        }

        var type = CertificateType(cert);
        var expiry = new DateTimeOffset(cert.NotAfter.ToUniversalTime());
        foreach (var host in hosts)
        {
            var website = host.ToLowerInvariant();
            if (!ProtocolText.IsWebsite(website))
            {
                throw new InvalidDataException("Invalid certificate hostname.");
            }
            var validation = rules.FirstOrDefault(r => r.Matches(website))?.ValidationPluginOptions ?? local;
            results.Add(new CertificateStatus(website, expiry, type, validation?.Challenge() ?? "unknown")
            {
                RenewalId = renewalId,
                LastRenewal = last
            });
        }
    }

    private static string CertificateType(X509Certificate2 cert)
    {
        using var rsa = cert.GetRSAPublicKey();
        if (rsa != null) { return $"RSA {rsa.KeySize}"; }
        using var ec = cert.GetECDsaPublicKey();
        if (ec == null) { return "unknown"; }
        return ec.ExportParameters(false).Curve.Oid.Value switch
        {
            "1.2.840.10045.3.1.7" => "ECDSA P-256",
            "1.3.132.0.34" => "ECDSA P-384",
            "1.3.132.0.35" => "ECDSA P-521",
            _ => $"ECDSA {ec.KeySize}"
        };
    }
}

internal sealed class SnapshotRenewal
{
    public string? Id { get; init; }
    public List<RenewResult>? History { get; init; }
    public SnapshotValidation? ValidationPluginOptions { get; init; }
    public string? PfxPasswordProtected { get; init; }
}

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true, GenerationMode = JsonSourceGenerationMode.Metadata)]
[JsonSerializable(typeof(SnapshotRenewal))]
[JsonSerializable(typeof(SnapshotRule[]))]
[JsonSerializable(typeof(SnapshotRules))]
internal partial class SnapshotJson : JsonSerializerContext;
