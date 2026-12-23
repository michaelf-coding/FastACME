using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    internal record StoredRegistration(string RegistrationSafe);

    /// <summary>
    /// A temporary registration file was found that cannot be resolved automatically.
    /// </summary>
    internal sealed class UnfinishedRegistrationWriteException(string file) :
        IOException("Unfinished acme-dns registration write.")
    {
        public string File { get; } = file;
    }

    public sealed class AcmeRegistrationProtection(ISettings settings, ProtectedStringFactory protection, ILogService log) : IPluginDataProtection
    {
        private string Shared => Path.Combine(settings.Client.ConfigRoot, "acme-dns");
        private string Legacy => Path.Combine(settings.Client.ConfigurationPath, "acme-dns");

        // A temporary file this recent may belong to a writer in another process.
        internal static readonly TimeSpan StaleWriteAge = TimeSpan.FromMinutes(1);

        internal string FileForDomain(Uri endpoint, string domain)
        {
            var server = endpoint.CleanUri();
            var legacy = Path.Combine(Legacy, server);
            var folder = Directory.Exists(legacy) ? legacy : Path.Combine(Shared, server);
            return Path.Combine(folder, $"{domain.CleanPath()}.json");
        }

        // Only an explicit configuration migration may remove machine protection.
        public async Task Encrypt()
        {
            var options = new EnumerationOptions { AttributesToSkip = FileAttributes.ReparsePoint, IgnoreInaccessible = false };
            foreach (var root in new[] { Shared, Legacy })
            {
                if (!Directory.Exists(root))
                {
                    continue;
                }
                foreach (var folder in Directory.EnumerateDirectories(root, "*", options))
                {
                    // An interrupted move can leave only the temporary file behind.
                    // Resolve those first so that a recovered registration is rewritten too.
                    foreach (var file in Directory.GetFiles(folder, "*.json.*", options))
                    {
                        if (file.EndsWith(".json.new", StringComparison.OrdinalIgnoreCase) ||
                            file.EndsWith(".json.previous", StringComparison.OrdinalIgnoreCase))
                        {
                            try
                            {
                                await Recover(file[..file.LastIndexOf('.')]);
                            }
                            catch (UnfinishedRegistrationWriteException)
                            {
                                throw new InvalidDataException($"Unfinished acme-dns registration write for {Path.GetFileName(file)}.");
                            }
                        }
                    }
                    foreach (var file in Directory.GetFiles(folder, "*.json*", options))
                    {
                        if (!file.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                        try
                        {
                            await Read(file, rewrite: true);
                        }
                        catch (Exception ex) when (ex is not FileTrustException)
                        {
                            throw new InvalidDataException($"Unable to change protection for acme-dns registration {Path.GetFileName(file)}.");
                        }
                    }
                }
            }
        }

        /// <summary>
        /// Resolve a temporary file left behind by an interrupted write, or throw
        /// when the state of the registration cannot be established.
        /// </summary>
        private async Task Recover(string file)
        {
            var previous = file + ".previous";
            if (File.Exists(previous))
            {
                throw new UnfinishedRegistrationWriteException(previous);
            }
            var temporary = file + ".new";
            if (!File.Exists(temporary))
            {
                return;
            }
            if (DateTime.UtcNow - File.GetLastWriteTimeUtc(temporary) < StaleWriteAge)
            {
                throw new UnfinishedRegistrationWriteException(temporary);
            }
            if (File.Exists(file))
            {
                // The move into place is atomic, so the registration is complete and
                // the temporary file is the remainder of an interrupted rewrite.
                File.Delete(temporary);
                return;
            }
            // An interrupted first save. Keep the issued credentials only if the
            // temporary file is complete and in the format that Write produces.
            FileTrust.Require(new FileInfo(temporary), settings, log);
            try
            {
                var stored = JsonSerializer.Deserialize(await File.ReadAllTextAsync(temporary), AcmeJson.Default.StoredRegistration);
                if (stored?.RegistrationSafe == null ||
                    protection.Parse(stored.RegistrationSafe) is not { Error: false, Value: { } json })
                {
                    throw new InvalidDataException();
                }
                RegisterResponse.Parse(json);
            }
            catch (Exception ex) when (ex is JsonException or InvalidDataException)
            {
                throw new UnfinishedRegistrationWriteException(temporary);
            }
            File.Move(temporary, file, overwrite: false);
        }

        internal async Task<RegisterResponse?> Read(string file, bool rewrite = false)
        {
            await Recover(file);
            if (File.Exists(file))
            {
                FileTrust.Require(new FileInfo(file), settings, log);
            }
            string original;
            try
            {
                original = await File.ReadAllTextAsync(file);
            }
            catch (IOException ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                return null;
            }

            var json = original;
            using var document = JsonDocument.Parse(original);
            if (document.RootElement.TryGetProperty(nameof(StoredRegistration.RegistrationSafe), out var field))
            {
                var text = field.GetString() ?? throw new InvalidDataException();
                var parsed = protection.Parse(text);
                if (parsed.Error || parsed.Value == null)
                {
                    throw new InvalidDataException();
                }
                json = parsed.Value;
                // Clear-prefixed and line-wrapped Base64 values also parse successfully.
                rewrite |= !parsed.WasEncrypted && (settings.Security.EncryptConfig || text != parsed.DiskValue(false));
            }
            else
            {
                rewrite = true;
            }

            var registration = RegisterResponse.Parse(json);
            if (rewrite)
            {
                // Keep unrecognized fields from the original server response.
                await Write(file, json, original);
            }
            return registration;
        }

        internal Task Create(string file, RegisterResponse registration) =>
            Write(file, JsonSerializer.Serialize(registration, AcmeJson.Default.RegisterResponse), null);

        private async Task Write(string file, string json, string? original)
        {
            var encoded = protection.Create(json).DiskValue(settings.Security.EncryptConfig) ?? throw new InvalidDataException();
            var content = JsonSerializer.Serialize(new StoredRegistration(encoded), AcmeJson.Default.StoredRegistration);
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            var temporary = file + ".new";
            // Create with private permissions before writing any data. Move the verified
            // file into place so a permissive legacy ACL is not restored on replacement.
            var stream = CreatePrivateFile(temporary);
            try
            {
                await using (stream)
                {
                    await stream.WriteAsync(Encoding.UTF8.GetBytes(content));
                    stream.Flush(flushToDisk: true);
                }
                var verified = JsonSerializer.Deserialize(await File.ReadAllTextAsync(temporary), AcmeJson.Default.StoredRegistration);
                if (verified == null || protection.Parse(verified.RegistrationSafe) is not { Error: false } check ||
                    check.Value != json || (original != null && await File.ReadAllTextAsync(file) != original))
                {
                    throw new IOException("Unable to verify acme-dns registration.");
                }
                File.Move(temporary, file, overwrite: original != null);
            }
            catch
            {
                File.Delete(temporary);
                throw;
            }
        }

        private static FileStream CreatePrivateFile(string file)
        {
            if (!OperatingSystem.IsWindows())
            {
                return new FileStream(file, new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
                });
            }
            using var identity = WindowsIdentity.GetCurrent();
            var security = new FileSecurity();
            security.SetAccessRuleProtection(true, false);
            foreach (var sid in new[]
            {
                identity.User ?? throw new UnauthorizedAccessException(),
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)
            })
            {
                security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
            }
            return new FileInfo(file).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096, FileOptions.None, security);
        }
    }
}
