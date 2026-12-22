using PKISharp.WACS.Client;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    [IPlugin.Plugin1<
        WebDavOptions, WebDavOptionsFactory, 
        HttpValidationCapability, WebDavJson, WebDavArguments>
        ("7e191d0e-30d1-47b3-ae2e-442499d33e16",
        "WebDav", "Upload verification files via WebDav")]
    public class WebDav : HttpValidation<WebDavOptions>, IDisposable
    {
        private readonly WebDavClientWrapper _webdavClient;

        public WebDav(
            WebDavOptions options, 
            HttpValidationParameters pars,
            IProxyService proxy,
            SecretServiceManager secretService) :
            this(options, pars, new WebDavClientWrapper(
                options.Credential,
                pars.LogService, 
                proxy, 
                secretService,
                pars.Settings.Validation.AllowInsecureTransport)) { }

        internal WebDav(WebDavOptions options, HttpValidationParameters pars, WebDavClientWrapper client)
            : base(options, pars) => _webdavClient = client;

        // The validation scope owns the client across serial and parallel batches.
        public override ParallelOperations Parallelism => base.Parallelism | ParallelOperations.Reuse;

        public void Dispose() => _webdavClient.Dispose();

        protected override async Task DeleteFile(string path) 
        { 
            await _webdavClient.Delete(path);
        }

        protected override async Task DeleteFolder(string path)
        {
            await _webdavClient.Delete(path);
        }

        protected override async Task<bool> IsEmpty(string path)
        {
            return await _webdavClient.IsEmpty(path);
        }

        protected override char PathSeparator => '/';

        protected override string FolderKey(string path) => new Uri(WebDavClientWrapper.NormalizePath(path)).AbsoluteUri;

        protected override async Task WriteFile(string path, string content)
        {
            await _webdavClient.Upload(path, content, RecordCreatedFolder);
        }

        protected override Task<bool> TryCreateWebConfig(string path, string content) =>
            _webdavClient.Upload(path, content, RecordCreatedFolder, createOnly: true);
    }
}
