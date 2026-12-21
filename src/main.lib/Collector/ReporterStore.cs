using System;
using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PKISharp.WACS.Collector
{
    internal sealed record ReporterState(CollectorTarget Target, byte[] PrivateKey,
        DateTimeOffset LastSuccess, DateTimeOffset NextAttempt) : IDisposable
    {
        // Absent in state written before remote management existed. Absent means off.
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public ManagementState? Management { get; init; }

        // Set when the collector refused version 1 reports with renewal results. Until this time,
        // version 1 reports leave the results out. Absent means results are sent.
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public DateTimeOffset? RenewalResultsRetryAt { get; init; }

        public void Dispose() => CryptographicOperations.ZeroMemory(PrivateKey);
    }

    [JsonSerializable(typeof(ReporterState))]
    internal partial class ReporterJson : JsonSerializerContext { }

    internal sealed class ReporterStore(string? dataRoot)
    {
        private const UnixFileMode FileMode600 = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        private const UnixFileMode DirectoryMode700 = FileMode600 | UnixFileMode.UserExecute;

        internal string Root { get; } = dataRoot != null
            ? Path.Combine(dataRoot, "reporter")
            : OperatingSystem.IsWindows()
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FastACME-Reporter")
                : "/var/lib/fastacme-reporter";

        internal string StatePath => Path.Combine(Root, "state.json");
        internal bool Configured => File.Exists(StatePath);

        // Lock only during a report or enrollment. A sleeping service must not
        // prevent reconfiguration, and must re-read the latest state on wakeup.
        internal FileStream Acquire()
        {
            if (OperatingSystem.IsWindows())
            {
                EnsureWindowsDirectory();
            }
            else
            {
                var directory = Directory.CreateDirectory(Root, DirectoryMode700);
                if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                    (dataRoot == null && !ReporterService.IsRootOwned(Root)) ||
                    File.GetUnixFileMode(Root) != DirectoryMode700)
                {
                    throw new UnauthorizedAccessException();
                }
            }
            return OpenPrivate(Path.Combine(Root, "report.lock"), FileMode.OpenOrCreate);
        }

        [SupportedOSPlatform("windows")]
        private void EnsureWindowsDirectory()
        {
            var directory = new DirectoryInfo(Root);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            using var identity = WindowsIdentity.GetCurrent();
            var owner = dataRoot == null ? admins : identity.User!;
            if (!directory.Exists)
            {
                directory.Parent!.Create();
                var acl = new DirectorySecurity();
                acl.SetAccessRuleProtection(true, false);
                acl.SetOwner(owner);
                foreach (var sid in new[] { system, owner })
                {
                    acl.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None, AccessControlType.Allow));
                }
                directory.Create(acl);
                directory.Refresh();
            }
            // Refuse an untrusted pre-existing ProgramData directory.
            if (directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new UnauthorizedAccessException();
            }
            var security = directory.GetAccessControl();
            if (!owner.Equals(security.GetOwner(typeof(SecurityIdentifier))) || !security.AreAccessRulesProtected)
            {
                throw new UnauthorizedAccessException();
            }
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType == AccessControlType.Allow &&
                    !system.Equals(rule.IdentityReference) && !owner.Equals(rule.IdentityReference))
                {
                    throw new UnauthorizedAccessException();
                }
            }
        }

        private static FileStream OpenPrivate(string path, FileMode mode)
        {
            var options = new FileStreamOptions { Access = FileAccess.Write, Mode = mode, Share = FileShare.None };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = FileMode600;
            }
            return new FileStream(path, options);
        }

        internal ReporterState Read()
        {
            if (File.GetAttributes(StatePath).HasFlag(FileAttributes.ReparsePoint) ||
                (OperatingSystem.IsLinux() && dataRoot == null && !ReporterService.IsRootOwned(StatePath)) ||
                (!OperatingSystem.IsWindows() && File.GetUnixFileMode(StatePath) != FileMode600))
            {
                throw new UnauthorizedAccessException();
            }
            var bytes = File.ReadAllBytes(StatePath);
            if (OperatingSystem.IsWindows())
            {
                bytes = ProtectedData.Unprotect(bytes, null, DataProtectionScope.LocalMachine);
            }
            try
            {
                return JsonSerializer.Deserialize(bytes, ReporterJson.Default.ReporterState)
                    ?? throw new InvalidDataException();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        internal void Save(ReporterState state)
        {
            var temporary = Path.Combine(Root, Path.GetRandomFileName());
            var bytes = JsonSerializer.SerializeToUtf8Bytes(state, ReporterJson.Default.ReporterState);
            try
            {
                var payload = OperatingSystem.IsWindows()
                    ? ProtectedData.Protect(bytes, null, DataProtectionScope.LocalMachine)
                    : bytes;
                using (var output = OpenPrivate(temporary, FileMode.CreateNew))
                {
                    output.Write(payload);
                    output.Flush(true);
                }
                File.Move(temporary, StatePath, overwrite: true);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
                File.Delete(temporary);
            }
        }
    }
}
