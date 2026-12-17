// Modified by the FastACME project from simple-acme.
using Autofac;
using Autofac.Core;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Validation;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests
{
    internal sealed class AcmeDnsTestContext : IDisposable
    {
        private static readonly Lazy<AssemblyService> Assemblies = new(() => new TestAssemblyService());
        private readonly DirectoryInfo _configRoot = Directory.CreateTempSubdirectory("acme-dns-test-");
        private readonly IContainer _container;

        public RecordingLogService Log { get; } = new();
        public MockSettingsService Settings { get; }
        public ProtectedStringFactory Protection { get; }
        public AcmeJson Json => _container.Resolve<AcmeJson>();
        public WacsJson RenewalJson => _container.Resolve<WacsJson>();
        public RecordingInputService Input { get; }
        public RecordingHandler Handler { get; } = new();
        public IProxyService Proxy { get; }
        public SecretServiceManager Secrets { get; }
        public Mock.Services.SecretService SecretStore { get; } = new();

        public AcmeDnsTestContext(List<string>? inputs = null, bool encrypt = true, IProtector? protector = null)
        {
            Protection = new ProtectedStringFactory(protector ?? new MockProtector(), Log);
            Settings = new MockSettingsService(new Settings
            {
                Client = new ClientSettings { ConfigurationPath = _configRoot.FullName },
                Security = new SecuritySettings { EncryptConfig = encrypt },
                Validation = new ValidationSettings
                {
                    Dns = new DnsSettings { PreValidation = new PreValidationSettings { Enabled = false } }
                }
            });
            Input = new RecordingInputService(inputs ?? []);
            Proxy = new TestProxyService(Handler);
            var builder = new ContainerBuilder();
            var plugins = new PluginService(Log, Assemblies.Value);
            builder.RegisterInstance(Log).As<ILogService>();
            builder.RegisterInstance(Settings).As<ISettings>();
            builder.RegisterInstance(Protection);
            builder.RegisterInstance(plugins).As<IPluginService>();
            builder.Register(c => (ISharingLifetimeScope)c.Resolve<ILifetimeScope>()).ExternallyOwned();
            builder.RegisterType<AcmeJson>();
            WacsJson.Configure(builder);
            builder.RegisterInstance(SecretStore);
            _container = builder.Build();
            Secrets = new SecretServiceManager(_container, Input, plugins, Log);
        }

        public AcmeDnsClient Client(Uri uri, NetworkCredentialOptions? credential = null) =>
            new(null!, Proxy, Log, Settings, Input, new AcmeOptions { BaseUri = uri.AbsoluteUri, Credential = credential }, Secrets, Protection);

        public AcmeOptionsFactory Factory(string[] args, Target? target = null)
        {
            var parser = new ArgumentsParser(Log, Assemblies.Value, args);
            var arguments = new ArgumentsInputService(Log, parser, Input, Secrets, Protection);
            return new AcmeOptionsFactory(target ?? new Target(null, null, []),
                null!, Log, Settings, Proxy, Secrets, arguments, Protection);
        }

        public const string Registration = """{"username":"api-user","password":"api-key","subdomain":"subdomain","fulldomain":"subdomain.acme-dns.example"}""";

        public async Task<string> WriteRegistration(Uri uri, string content = Registration, bool shared = false)
        {
            var root = shared ? Settings.Client.ConfigRoot : Settings.Client.ConfigurationPath;
            var path = Directory.CreateDirectory(Path.Combine(root, "acme-dns", uri.CleanUri()));
            var file = Path.Combine(path.FullName, "example.com.json");
            await File.WriteAllTextAsync(file, content);
            return file;
        }

        public void Dispose()
        {
            Handler.Dispose();
            _container.Dispose();
            _configRoot.Delete(true);
        }

        private sealed class TestAssemblyService : AssemblyService
        {
            public TestAssemblyService() : base(new Mock.Services.LogService())
            {
                // Make the fixture independent of plugins installed beside the test runner.
                _allTypes.Clear();
                _allTypes.AddRange([new(typeof(Acme)), new(typeof(AcmeArguments)), new(typeof(Plugins.TargetPlugins.Manual)),
                    new(typeof(Mock.Services.SecretService))]);
            }
        }

        internal sealed class RecordingLogService : Mock.Services.LogService, ILogService
        {
            public List<string> Errors { get; } = [];
            public List<string> Diagnostics { get; } = [];
            public new void Debug(string message, params object?[] items) =>
                Diagnostics.Add($"{message} {string.Join(" ", items)}");
            public new void Verbose(string message, params object?[] items) =>
                Diagnostics.Add($"{message} {string.Join(" ", items)}");
            public new void Error(Exception? ex, string message, params object?[] items) =>
                Errors.Add($"{message} {string.Join(" ", items)} {ex}");
            public new void Error(string message, params object?[] items) => Error(null, message, items);
        }

        internal sealed class RecordingInputService(List<string> inputs) : Mock.Services.InputService(inputs), IInputService
        {
            public bool ContinueSetup { get; set; } = true;
            public new Task<bool> Wait(string message = "") => Task.FromResult(ContinueSetup);
            public List<string?> ShownValues { get; } = [];
            public List<(string Message, bool Default)> Questions { get; } = [];
            public new void Show(string? label, string? value = null, int level = 0) => ShownValues.Add(value);
            public new Task<bool> PromptYesNo(string message, bool defaultOption)
            {
                Questions.Add((message, defaultOption));
                return base.PromptYesNo(message, defaultOption);
            }
        }

        internal sealed class RecordingHandler : HttpMessageHandler
        {
            public int RequestCount { get; private set; }
            public AuthenticationHeaderValue? Authorization { get; private set; }
            public HttpMethod? Method { get; private set; }
            public Uri? RequestUri { get; private set; }
            public string? ApiUser { get; private set; }
            public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
            public Exception? Failure { get; set; }
            public string Body { get; set; } = "null";
            public string? ApiKey { get; private set; }

            public string? RequestBody { get; private set; }

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                RequestCount++;
                Authorization = request.Headers.Authorization;
                Method = request.Method;
                RequestUri = request.RequestUri;
                ApiUser = request.Headers.TryGetValues("X-Api-User", out var users) ? users.Single() : null;
                ApiKey = request.Headers.TryGetValues("X-Api-Key", out var keys) ? keys.Single() : null;
                RequestBody = await request.Content!.ReadAsStringAsync(cancellationToken);
                if (Failure != null)
                {
                    throw Failure;
                }
                return new HttpResponseMessage(Status) { Content = new StringContent(Body) };
            }
        }

        private sealed class TestProxyService(HttpMessageHandler handler) : IProxyService
        {
            public SslProtocols SslProtocols { get; set; }
            public WindowsProxyUsePolicy ProxyType => throw new NotImplementedException();
            public Task<HttpClient> GetHttpClient(bool checkSsl = true) => throw new NotSupportedException();
            public Task<HttpClient> GetSensitiveHttpClient() => Task.FromResult(new HttpClient(handler, false));
            public Task<HttpMessageHandler> GetHttpMessageHandler() => throw new NotImplementedException();
            public Task<IWebProxy?> GetWebProxy() => throw new NotImplementedException();
            public void Disable() => throw new NotImplementedException();
        }
    }
}
