using PKISharp.WACS.Clients;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Net;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    [IPlugin.Plugin1<
        SftpOptions, SftpOptionsFactory,
        HttpValidationCapability, SftpJson, SftpArguments>   
        ("048aa2e7-2bce-4d3e-b731-6e0ed8b8170d",
        "SFTP", "Upload verification files via SSH-FTP")]
    public class Sftp(
        SftpOptions options,
        HttpValidationParameters pars,
        SecretServiceManager secretService,
        IValidationOptionsService validationOptions) : HttpValidation<SftpOptions>(options, pars)
    {
        internal const string HostKeyRequired = "Set the SHA-256 fingerprint of the SSH host key with --sftp-hostkey. It is required because Validation.RequirePinnedHostKey is enabled.";

        private SshFtpClient? _sshFtpClient;
        internal async Task<SshFtpClient> GetClient()
        {
            if (_sshFtpClient != null)
            {
                return _sshFtpClient;
            }
            if (_settings.Validation.RequirePinnedHostKey && string.IsNullOrWhiteSpace(_options.HostKeyFingerprint))
            {
                throw new InvalidOperationException(HostKeyRequired);
            }
            var credential = default(NetworkCredential);
            if (_options.Credential != null)
            {
                credential = await _options.Credential.GetCredential(secretService);
            }
            _sshFtpClient = new SshFtpClient(credential, _log, _options.HostKeyFingerprint, RecordHostKey);
            return _sshFtpClient;
        }

        /// <summary>
        /// Store the host key accepted on the first connection. For the options of a
        /// renewal it is saved with the renewal after this run. Global options are
        /// saved immediately, and the validation stops when that is not possible.
        /// </summary>
        internal void RecordHostKey(string fingerprint)
        {
            _options.HostKeyFingerprint = fingerprint;
            if (ReferenceEquals(_renewal.ValidationPluginOptions, _options))
            {
                _log.Warning("Stored SSH host key SHA256:{fingerprint} for this renewal. Later connections require this key.", fingerprint);
                return;
            }
            var failure = default(Exception);
            try
            {
                if (validationOptions.SaveChanges(_options).GetAwaiter().GetResult())
                {
                    _log.Warning("Stored SSH host key SHA256:{fingerprint} in the global validation options. Later connections require this key.", fingerprint);
                    return;
                }
            }
            catch (Exception ex)
            {
                failure = ex;
            }
            _options.HostKeyFingerprint = null;
            throw new InvalidOperationException($"Unable to store SSH host key SHA256:{fingerprint} in the global validation options. Set it with --sftp-hostkey.", failure);
        }

        protected override char PathSeparator => '/';

        protected override string FolderKey(string path) => SshFtpClient.CreateUri(path).AbsoluteUri;

        protected override async Task DeleteFile(string path)
        {
            var client = await GetClient();
            client.Delete(path, SshFtpClient.FileType.File);
        } 

        protected override async Task DeleteFolder(string path)
        {
            var client = await GetClient();
            client.Delete(path, SshFtpClient.FileType.Directory);
        }

        protected override async Task<bool> IsEmpty(string path)
        {
            var client = await GetClient();
            return client.IsEmpty(path);
        }

        protected override async Task WriteFile(string path, string content)
        {
            var client = await GetClient();
            client.Upload(path, content, RecordCreatedFolder);
        }

        protected override async Task<bool> TryCreateWebConfig(string path, string content)
        {
            var client = await GetClient();
            return client.Upload(path, content, RecordCreatedFolder, createOnly: true);
        }
    }
}
