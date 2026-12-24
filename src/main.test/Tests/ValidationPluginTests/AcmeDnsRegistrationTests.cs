using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Encryption;
using PKISharp.WACS.UnitTests.Tests.RenewalTests;
using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests
{
    [TestClass]
    public class AcmeDnsRegistrationTests
    {
        private static readonly Uri Server = new("https://acme-dns.example/");

        [TestMethod]
        public async Task WindowsMachineProtectionRoundTripsSyntheticRegistration()
        {
            if (!OperatingSystem.IsWindows())
            {
                Assert.Inconclusive("Requires Windows machine protection.");
                return;
            }
            using var context = new AcmeDnsTestContext(protector: new DpApiProtector());
            var file = await context.WriteRegistration(Server);
            Assert.IsTrue(await context.Client(Server).Update("example.com", "token"));
            var protectedValue = await ReadProtectedValue(file);
            Assert.StartsWith("enc-", protectedValue);
            Assert.AreEqual(AcmeDnsTestContext.Registration, context.Protection.Parse(protectedValue).Value);
        }

        [TestMethod]
        [DataRow(".previous")]
        [DataRow(".new")]
        public async Task IncompleteMigrationBlocksReplacement(string suffix)
        {
            using var context = new AcmeDnsTestContext();
            var file = await context.WriteRegistration(Server);
            File.Move(file, file + suffix);
            Assert.IsFalse(await context.Client(Server).EnsureRegistration("example.com", true));
            Assert.IsNull(context.Handler.RequestUri);
            Assert.IsFalse(File.Exists(file));
            var store = new AcmeRegistrationProtection(context.Settings, context.Protection, context.Log);
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => store.Encrypt());
            Assert.AreEqual(AcmeDnsTestContext.Registration, await File.ReadAllTextAsync(file + suffix));
            Assert.Contains(file + suffix, string.Join(" ", context.Log.Errors));

            // Age alone does not make an unverifiable file safe to use or remove.
            File.SetLastWriteTimeUtc(file + suffix, DateTime.UtcNow.AddHours(-1));
            Assert.IsFalse(await context.Client(Server).EnsureRegistration("example.com", true));
            Assert.IsNull(context.Handler.RequestUri);
            Assert.AreEqual(AcmeDnsTestContext.Registration, await File.ReadAllTextAsync(file + suffix));
        }

        [TestMethod]
        [DataRow("", false)]
        [DataRow("", true)]
        [DataRow(".new", false)]
        public async Task RegistrationThatFailsTheOwnershipCheckIsNotUsed(string suffix, bool folder)
        {
            using var context = new AcmeDnsTestContext();
            var file = await context.WriteRegistration(Server);
            Assert.IsTrue(await context.Client(Server).Update("example.com", "token"));
            var stored = await File.ReadAllTextAsync(file);
            if (suffix != "")
            {
                File.Move(file, file + suffix);
                File.SetLastWriteTimeUtc(file + suffix, DateTime.UtcNow.AddHours(-1));
            }
            RenewalPersistenceTests.AllowWriteByOthers(folder ? Path.GetDirectoryName(file)! : file + suffix);
            context.Handler.RequestUri = null;

            Assert.IsFalse(await context.Client(Server).Update("example.com", "token"));
            Assert.IsFalse(await context.Client(Server).EnsureRegistration("example.com", true));
            Assert.IsNull(context.Handler.RequestUri);
            Assert.Contains(file + suffix, string.Join(" ", context.Log.Errors));
            var store = new AcmeRegistrationProtection(context.Settings, context.Protection, context.Log);
            await Assert.ThrowsExactlyAsync<FileTrustException>(store.Encrypt);
            Assert.AreEqual(stored, await File.ReadAllTextAsync(file + suffix));
        }

        [TestMethod]
        public async Task StaleTemporaryFileFromInterruptedRewriteIsRemoved()
        {
            using var context = new AcmeDnsTestContext();
            var file = await context.WriteRegistration(Server);
            Assert.IsTrue(await context.Client(Server).Update("example.com", "token"));
            var stored = await File.ReadAllTextAsync(file);
            await File.WriteAllTextAsync(file + ".new", "{\"Registration");

            // A recent temporary file may belong to another process.
            Assert.IsFalse(await context.Client(Server).Update("example.com", "token"));
            Assert.IsTrue(File.Exists(file + ".new"));

            File.SetLastWriteTimeUtc(file + ".new", DateTime.UtcNow - AcmeRegistrationProtection.StaleWriteAge - TimeSpan.FromSeconds(5));
            Assert.IsTrue(await context.Client(Server).Update("example.com", "token"));
            Assert.IsFalse(File.Exists(file + ".new"));
            Assert.AreEqual(stored, await File.ReadAllTextAsync(file));
        }

        [TestMethod]
        public async Task InterruptedFirstSaveIsCompletedOnlyWhenTheTemporaryFileIsValid()
        {
            using var context = new AcmeDnsTestContext();
            var file = await context.WriteRegistration(Server);
            Assert.IsTrue(await context.Client(Server).Update("example.com", "token"));
            var stored = await File.ReadAllTextAsync(file);
            File.Move(file, file + ".new");
            File.SetLastWriteTimeUtc(file + ".new", DateTime.UtcNow.AddHours(-1));

            var store = new AcmeRegistrationProtection(context.Settings, context.Protection, context.Log);
            await store.Encrypt();
            Assert.IsFalse(File.Exists(file + ".new"));
            Assert.AreEqual(AcmeDnsTestContext.Registration, context.Protection.Parse(await ReadProtectedValue(file)).Value);
            Assert.IsTrue(await context.Client(Server).Update("example.com", "token"));

            File.Move(file, file + ".new");
            await File.WriteAllTextAsync(file + ".new", stored[..(stored.Length / 2)]);
            File.SetLastWriteTimeUtc(file + ".new", DateTime.UtcNow.AddHours(-1));
            Assert.IsFalse(await context.Client(Server).Update("example.com", "token"));
            Assert.IsFalse(File.Exists(file));
            Assert.IsTrue(File.Exists(file + ".new"));
        }

        [TestMethod]
        [DataRow(true, true)]
        [DataRow(true, false)]
        [DataRow(false, true)]
        [DataRow(false, false)]
        public async Task NoncanonicalPortableRegistrationIsReprotectedOnRead(bool encrypt, bool clearText)
        {
            using var context = new AcmeDnsTestContext(encrypt: encrypt);
            var portable = context.Protection.Create(AcmeDnsTestContext.Registration).DiskValue(false)!;
            var value = clearText ? "clear-" + AcmeDnsTestContext.Registration : portable.Insert(8, "\r\n");
            var content = JsonSerializer.Serialize(new StoredRegistration(value), AcmeJson.Default.StoredRegistration);
            var file = await context.WriteRegistration(Server, content);

            Assert.IsTrue(await context.Client(Server).Update("example.com", "token"));
            var rewritten = await ReadProtectedValue(file);
            if (encrypt)
            {
                Assert.StartsWith("enc-", rewritten);
            }
            else
            {
                Assert.AreEqual(portable, rewritten);
            }
            Assert.AreEqual(AcmeDnsTestContext.Registration, context.Protection.Parse(rewritten).Value);
            AssertPrivate(file);
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task LegacyRegistrationMigratesInPlaceAndCanBeReused(bool shared)
        {
            using var context = new AcmeDnsTestContext();
            var original = AcmeDnsTestContext.Registration.Replace("}", ",\"extra\":true}");
            var file = await context.WriteRegistration(Server, original, shared);
            Assert.IsTrue(await context.Client(Server).Update("example.com", "first"));
            var encoded = await ReadProtectedValue(file);
            Assert.StartsWith("enc-", encoded);
            Assert.AreEqual(original, context.Protection.Parse(encoded).Value);
            Assert.IsTrue(await context.Client(Server).Update("example.com", "second"));
            Assert.AreEqual("api-key", context.Handler.ApiKey);
            Assert.AreEqual(encoded, await ReadProtectedValue(file));
            Assert.HasCount(1, Directory.GetFiles(Path.GetDirectoryName(file)!));
            AssertPrivate(file);
        }

        [TestMethod]
        public async Task NewRegistrationIsProtectedBeforeInteractiveSetupCanBeCancelled()
        {
            using var context = new AcmeDnsTestContext();
            context.Handler.Body = AcmeDnsTestContext.Registration;
            context.Input.ContinueSetup = false;
            Assert.IsFalse(await context.Client(Server).EnsureRegistration("example.com", true));
            Assert.Contains("subdomain.acme-dns.example.", context.Input.ShownValues);
            var file = new AcmeRegistrationProtection(context.Settings, context.Protection, context.Log).FileForDomain(Server, "example.com");
            Assert.StartsWith("enc-", await ReadProtectedValue(file));
            AssertPrivate(file);
            Assert.IsTrue(await context.Client(Server).Update("example.com", "token"));
            Assert.AreEqual("api-key", context.Handler.ApiKey);
        }

        [TestMethod]
        public async Task MachineMoveReprotectsBothLayoutsWithoutDowngradingOnOrdinaryReads()
        {
            using var context = new AcmeDnsTestContext();
            var shared = await context.WriteRegistration(Server, shared: true);
            var legacy = await context.WriteRegistration(Server);
            var store = new AcmeRegistrationProtection(context.Settings, context.Protection, context.Log);
            await store.Encrypt();
            var portable = context.Settings.MergeTyped(new Settings { Security = new SecuritySettings { EncryptConfig = false } }, null);
            var migration = new AcmeRegistrationProtection(portable, context.Protection, context.Log);
            await migration.Read(legacy);
            Assert.StartsWith("enc-", await ReadProtectedValue(legacy));
            await migration.Encrypt();
            foreach (var path in new[] { shared, legacy })
            {
                Assert.AreEqual(context.Protection.Create(AcmeDnsTestContext.Registration).DiskValue(false), await ReadProtectedValue(path));
                AssertPrivate(path);
            }
            await store.Read(legacy);
            Assert.StartsWith("enc-", await ReadProtectedValue(legacy));
            await store.Encrypt();
            Assert.StartsWith("enc-", await ReadProtectedValue(shared));
        }

        [TestMethod]
        [DataRow("malformed")]
        [DataRow("""{"username":"api-user","password":"api-key"}""")]
        [DataRow("""{"RegistrationSafe":"enc-corrupt!"}""")]
        [DataRow("""{"username":"user","password":"api-key\nbad","subdomain":"id","fulldomain":"id.example"}""")]
        public async Task InvalidRegistrationsCannotBeSentOrReplaced(string content)
        {
            using var context = new AcmeDnsTestContext();
            var file = await context.WriteRegistration(Server, content);
            var client = context.Client(Server);
            Assert.IsFalse(await client.Update("example.com", "token"));
            Assert.IsFalse(await client.EnsureRegistration("example.com", true));
            Assert.IsNull(context.Handler.RequestUri);
            Assert.IsEmpty(context.Input.ShownValues);
            Assert.AreEqual(content, await File.ReadAllTextAsync(file));
            Assert.DoesNotContain("api-key", string.Join(" ", context.Log.Errors));
        }

        [TestMethod]
        public async Task FailedProtectionVerificationDoesNotDestroyLegacyRegistration()
        {
            using var context = new AcmeDnsTestContext(protector: new BrokenProtector());
            var file = await context.WriteRegistration(Server);
            Assert.IsFalse(await context.Client(Server).Update("example.com", "token"));
            var store = new AcmeRegistrationProtection(context.Settings, context.Protection, context.Log);
            await Assert.ThrowsExactlyAsync<InvalidDataException>(() => store.Encrypt());
            Assert.AreEqual(AcmeDnsTestContext.Registration, await File.ReadAllTextAsync(file));
            Assert.IsFalse(File.Exists(file + ".new"));
            Assert.IsNull(context.Handler.RequestUri);
        }

        [TestMethod]
        public async Task FailedVaultResolutionOrBadPasswordStopsBeforeHttp()
        {
            using var context = new AcmeDnsTestContext();
            await context.WriteRegistration(Server);
            foreach (var secret in new[]
            {
                context.Protection.Parse("enc-invalid!"),
                context.Protection.Create("vault://mock/missing"),
                context.Protection.Create("vault://unknown/key1")
            })
            {
                var client = context.Client(Server, new NetworkCredentialOptions("user", secret));
                Assert.IsFalse(await client.Update("example.com", "token"));
                Assert.IsNull(context.Handler.RequestUri);
            }
        }

        [TestMethod]
        public async Task RequestExceptionMessagesStayOutOfDiagnostics()
        {
            using var context = new AcmeDnsTestContext();
            context.Handler.Failure = new HttpRequestException("api-key");
            var client = context.Client(Server);
            Assert.IsFalse(await client.EnsureRegistration("example.com", true));
            await context.WriteRegistration(Server);
            Assert.IsFalse(await client.Update("example.com", "token"));
            Assert.HasCount(2, context.Log.Errors);
            Assert.DoesNotContain("api-key", string.Join(" ", context.Log.Errors));
        }

        private sealed class BrokenProtector : IProtector
        {
            public byte[] Protect(byte[] clearText) => [1];
            public byte[] Unprotect(byte[] encryptedText) => throw new InvalidOperationException();
        }

        private static async Task<string> ReadProtectedValue(string path)
        {
            var text = await File.ReadAllTextAsync(path);
            Assert.DoesNotContain("api-key", text);
            Assert.DoesNotContain("api-user", text);
            return JsonSerializer.Deserialize(text, AcmeJson.Default.StoredRegistration)!.RegistrationSafe;
        }

        private static void AssertPrivate(string path)
        {
            if (!OperatingSystem.IsWindows())
            {
                Assert.AreEqual(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
                return;
            }
            using var identity = WindowsIdentity.GetCurrent();
            var acl = new FileInfo(path).GetAccessControl();
            Assert.IsTrue(acl.AreAccessRulesProtected);
            var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>();
            foreach (var rule in rules)
            {
                var sid = (SecurityIdentifier)rule.IdentityReference;
                Assert.IsTrue(sid == identity.User || sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                    sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
            }
        }
    }
}
