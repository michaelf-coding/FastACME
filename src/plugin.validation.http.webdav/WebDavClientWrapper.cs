using PKISharp.WACS.Configuration;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using WebDav;

namespace PKISharp.WACS.Client
{
    internal class WebDavClientWrapper(
        NetworkCredentialOptions? options,
        ILogService log,
        IProxyService proxy,
        SecretServiceManager secretService,
        bool allowInsecureTransport = false,
        WebDavClient? initialClient = null) : IDisposable
    {
        private WebDavClient? _client = initialClient;
        private bool _insecureTransportLogged;

        private bool HasCredentials => options?.UserName != null;
        private async Task<WebDavClient> GetWebDavClientAsync()
        {
            if (_client != null)
            {
                return _client;
            }
            var credential = default(NetworkCredential);
            if (options != null && options.UserName != null)
            {
                credential = await options.GetCredential(secretService);
            }
            var handler = new HttpClientHandler()
            {
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                PreAuthenticate = true,
                UseProxy = true,
                UseDefaultCredentials = credential == null && proxy.ProxyType == WindowsProxyUsePolicy.UseWinInetProxy
            };
            if (credential != null)
            {
                handler.Credentials = credential;
            }
            var webProxy = await proxy.GetWebProxy();
            if (webProxy != null)
            {
                handler.Proxy = webProxy;
            }
            var temp = new WebDavClient(new HttpClient(handler, true));
            _client = temp;
            return _client;
        }

        /// <summary>
        /// Credentials are only sent over HTTP when explicitly allowed
        /// </summary>
        internal static bool TransportAccepted(string normalizedPath, bool hasCredentials, bool allowInsecure) =>
            !hasCredentials || allowInsecure || !normalizedPath.StartsWith("http:", StringComparison.OrdinalIgnoreCase);

        private void EnsureTransport(string normalizedPath)
        {
            if (TransportAccepted(normalizedPath, HasCredentials, false))
            {
                return;
            }
            if (!allowInsecureTransport)
            {
                throw new InvalidOperationException("WebDav credentials are only sent over HTTPS. Use an https:// path, or set Validation.AllowInsecureTransport to send them over HTTP.");
            }
            if (!_insecureTransportLogged)
            {
                _insecureTransportLogged = true;
                log.Warning("WebDav credentials are sent over HTTP because Validation.AllowInsecureTransport is enabled.");
            }
        }

        internal static string NormalizePath(string path)
        {
            return path.
                Replace("webdav:", "https:").
                Replace("dav:", "https:").
                Replace("\\\\", "https://").
                Replace("\\", "/");
        }

        public async Task<bool> Upload(string originalPath, string content, Action<string> folderCreated, bool createOnly = false)
        {
            try
            {
                var path = NormalizePath(originalPath);
                EnsureTransport(path);
                var client = await GetWebDavClientAsync();
                var uri = new Uri(path);
                var stream = new MemoryStream();
                using var writer = new StreamWriter(stream);
                writer.Write(content);
                writer.Flush();
                stream.Position = 0;
                var currentPath = $"{uri.Scheme}://{uri.Authority}";
                var directories = uri.AbsolutePath.Trim('/').Split('/');
                for (var i = 0; i < directories.Length - 1; i++)
                {
                    currentPath += $"/{directories[i]}";
                    if (!await FolderExists(currentPath))
                    {
                        var dirCreated = await client.Mkcol(currentPath);
                        if (!dirCreated.IsSuccessful)
                        {
                            throw new Exception($"path {currentPath} - {dirCreated.StatusCode} ({dirCreated.Description})");
                        }
                        folderCreated(currentPath);
                    }
                }
                // Upload file
                currentPath += $"/{directories[^1]}";
                var fileUploaded = createOnly
                    ? await client.PutFile(currentPath, stream, new PutFileParameters { Headers = [new("If-None-Match", "*")] })
                    : await client.PutFile(currentPath, stream);
                if (createOnly && fileUploaded.StatusCode == (int)HttpStatusCode.PreconditionFailed)
                {
                    return false;
                }
                if (!fileUploaded.IsSuccessful)
                {
                    throw new Exception($"{fileUploaded.StatusCode} ({fileUploaded.Description})");
                }
                return true;
            }
            catch (Exception ex)
            {
                log.Error("Error uploading file {path} {Message}", originalPath, ex.Message);
                throw;
            }
        }

        private async Task<bool> FolderExists(string path)
        {
            var client = await GetWebDavClientAsync();
            var exists = await client.Propfind(path);
            return exists.IsSuccessful &&
                exists.Resources.Count != 0 &&
                exists.Resources.First().IsCollection;
        }

        internal async Task<bool> IsEmpty(string path)
        {
            path = NormalizePath(path);
            EnsureTransport(path);
            var client = await GetWebDavClientAsync();
            var exists = await client.Propfind(path);
            var folder = new Uri(path);
            return exists.IsSuccessful && exists.Resources.All(resource =>
                resource.IsCollection && new Uri(folder, resource.Uri).AbsoluteUri.TrimEnd('/') == folder.AbsoluteUri.TrimEnd('/'));
        }

        public async Task Delete(string path)
        {
            path = NormalizePath(path);
            EnsureTransport(path);
            var client = await GetWebDavClientAsync();
            var deleted = await client.Delete(path);
            if (!deleted.IsSuccessful)
            {
                throw new IOException($"WebDAV delete failed for {path} - {deleted.StatusCode} ({deleted.Description})");
            }
        }

        public async Task<IEnumerable<string>> GetFiles(string path)
        {
            try
            {
                path = NormalizePath(path);
                EnsureTransport(path);
                var client = await GetWebDavClientAsync();
                var folderFiles = await client.Propfind(path);
                if (folderFiles.IsSuccessful)
                {
                    return folderFiles.Resources.Select(r => r.DisplayName).OfType<string>();
                }
            }
            catch (Exception ex)
            {
                log.Verbose("WebDav error {@ex}", ex);
            }
            return [];
        }

        #region IDisposable

        private bool disposedValue = false; // To detect redundant calls

        protected virtual void Dispose(bool disposing)
        {
            if (!disposedValue)
            {
                if (disposing)
                {
                    _client?.Dispose();
                }
                disposedValue = true;
            }
        }

        public void Dispose() => Dispose(true);

        #endregion
    }
}
