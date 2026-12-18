using Autofac;
using PKISharp.WACS.Services;
using Renci.SshNet;
using System;
using System.IO;
using System.Linq;
using System.Net;

namespace PKISharp.WACS.Clients
{
    /// <summary>
    /// Creating an Instance of SSH FTP Client.
    /// </summary>
    /// <param name="credential">Pass the credentials used for SSH (no certificate authentication).</param>
    /// <param name="log">Logging service has to be passed.</param>
    /// <param name="hostKeyFingerprint">SHA-256 fingerprint (Base64) of the expected host key, if known.</param>
    /// <param name="hostKeyRecorded">Called with the fingerprint of the host key accepted on the first connection when none was known.</param>
    internal class SshFtpClient(
        NetworkCredential? credential,
        ILogService log,
        string? hostKeyFingerprint = null,
        Action<string>? hostKeyRecorded = null)
    {
        private readonly object _hostKeyLock = new();
        private string? _hostKeyFingerprint = string.IsNullOrWhiteSpace(hostKeyFingerprint) ? null : hostKeyFingerprint;

        internal static Uri CreateUri(string path)
        {
            var sftpUriBuilder = new UriBuilder(new Uri(path));
            if (sftpUriBuilder.Port == -1)
            {
                sftpUriBuilder.Port = 22;
            }
            return sftpUriBuilder.Uri;
        }

        /// <summary>
        /// 
        /// </summary>
        /// <param name="sftpPathWithHost"></param>
        /// <returns></returns>
        private SftpClient CreateRequest(Uri uri)
        {
            if (credential == null)
            {
                throw new InvalidOperationException("No credentials have been provided");
            }
            // Create connection information
            // TODO Add Certificate authentication later on
            var connectionInfo = new ConnectionInfo(
                uri.Host, 
                uri.Port,
                credential.UserName,
                new PasswordAuthenticationMethod(credential.UserName, credential.Password));

            // Create client with specified authentication
            var client = new SftpClient(connectionInfo);

            // Return new client
            return client;
        }

        /// <summary>
        /// Connect after verifying the host key of the server
        /// </summary>
        private SftpClient Connect(Uri uri)
        {
            var client = CreateRequest(uri);
            string? expected;
            lock (_hostKeyLock)
            {
                expected = _hostKeyFingerprint;
            }
            string? received = null;
            client.HostKeyReceived += (_, e) =>
            {
                received = e.FingerPrintSHA256;
                e.CanTrust = HostKeyAccepted(expected, received);
            };
            try
            {
                client.Connect();
            }
            catch (Exception ex) when (received != null && !HostKeyAccepted(expected, received))
            {
                client.Dispose();
                throw new InvalidOperationException(
                    $"The SSH host key of {uri.Host} has changed. The server presented SHA256:{NormalizeFingerprint(received)}, " +
                    $"the renewal expects SHA256:{NormalizeFingerprint(expected) ?? expected}. If the new key is correct, " +
                    $"edit the renewal to confirm it, or set it with --sftp-hostkey {NormalizeFingerprint(received)}", ex);
            }
            if (expected == null && NormalizeFingerprint(received) is string recorded)
            {
                var notify = false;
                lock (_hostKeyLock)
                {
                    if (_hostKeyFingerprint == null)
                    {
                        _hostKeyFingerprint = recorded;
                        notify = true;
                    }
                }
                if (notify)
                {
                    hostKeyRecorded?.Invoke(recorded);
                }
            }
            return client;
        }

        /// <summary>
        /// Without a stored fingerprint any key is accepted, so that it can be
        /// recorded. Otherwise the received key must match the stored one.
        /// </summary>
        internal static bool HostKeyAccepted(string? stored, string? received)
        {
            if (string.IsNullOrWhiteSpace(stored))
            {
                return true;
            }
            var expected = NormalizeFingerprint(stored);
            var actual = NormalizeFingerprint(received);
            return expected != null && actual != null && string.Equals(expected, actual, StringComparison.Ordinal);
        }

        /// <summary>
        /// Base64 SHA-256 fingerprint without prefix and padding, or null
        /// when the value is empty or not a SHA-256 fingerprint.
        /// </summary>
        internal static string? NormalizeFingerprint(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }
            var fingerprint = value.Trim();
            if (fingerprint.StartsWith("SHA256:", StringComparison.OrdinalIgnoreCase))
            {
                fingerprint = fingerprint[7..];
            }
            fingerprint = fingerprint.TrimEnd('=');
            var bytes = new byte[32];
            if (fingerprint.Length != 43 ||
                !Convert.TryFromBase64String(fingerprint + "=", bytes, out var length) ||
                length != 32)
            {
                return null;
            }
            return fingerprint;
        }

        /// <summary>
        /// Read the fingerprint of the host key without logging in
        /// </summary>
        internal static string? ReadHostKeyFingerprint(Uri uri, string userName, ILogService log)
        {
            var connectionInfo = new ConnectionInfo(uri.Host, uri.Port, userName, new NoneAuthenticationMethod(userName));
            using var client = new SftpClient(connectionInfo);
            string? received = null;
            client.HostKeyReceived += (_, e) =>
            {
                received = e.FingerPrintSHA256;
                e.CanTrust = false;
            };
            try
            {
                client.Connect();
            }
            catch (Exception ex)
            {
                if (received == null)
                {
                    log.Warning("Unable to read the host key of {host}: {message}", uri.Host, ex.Message);
                }
            }
            return NormalizeFingerprint(received);
        }

        /// <summary>
        /// Upload file to sftp
        /// </summary>
        /// <param name="sftpPathWithHost">full path as string</param>
        /// <param name="content">content as string</param>
        public void Upload(string sftpPathWithHost, string content)
        {
            // Directory has to exist
            var uri = CreateUri(sftpPathWithHost);
            EnsureDirectories(uri);

            // Start upload process
            var stream = new MemoryStream();
            using var writer = new StreamWriter(stream);
            // Write content into memorystream
            writer.Write(content);
            writer.Flush();
            stream.Position = 0;

            // Setup connection
            var client = Connect(uri);

            // Copy data onto sftp
            client.UploadFile(stream, uri.AbsolutePath);

            // Log for debugging
            var statusDescription = client.Exists(uri.AbsolutePath) ? "Completed" : "Failed";
            log.Verbose("Upload {sftpPath} status {StatusDescription}", sftpPathWithHost, statusDescription);

            // Close connection
            client.Disconnect();
            client.Dispose();
        }

        /// <summary>
        /// Ensures that the directory exists, if not, it will be created
        /// </summary>
        /// <param name="sftpPathWithHost">full path as string</param>
        private void EnsureDirectories(Uri uri)
        {
            // Setup connection
            var client = Connect(uri);

            // Get Directories
            var directories = uri.AbsolutePath.Split('/');

            // Check existance
            client.ChangeDirectory("/");

            if (directories.Length > 1)
            {
                // Start at one, because the first entry will be empty - Copied codestyle from FtpClient
                for (var i = 1; i < (directories.Length - 1); i++)
                {
                    if (client.Exists(directories[i]))
                    {
                        // Log for debugging
                        log.Verbose("Create {sftpPath} failed, may already exist", uri);
                    }
                    else
                    {
                        // Create directory, to ensure it exists
                        client.CreateDirectory(directories[i]);

                        // Log for debugging
                        var statusDescription = client.Exists(directories[i]) ? "Exists" : "Does not exist";
                        log.Verbose("Create {sftpPath} status {StatusDescription}", uri, statusDescription);
                    }

                    client.ChangeDirectory(directories[i]);
                }
            }

            // Close connection
            client.Disconnect();
            client.Dispose();
        }

        /// <summary>
        /// Get a list of files from a path.
        /// </summary>
        /// <param name="sftpPathWithHost">SFTP Path</param>
        /// <returns>Strings separated by comma (e.g. "File.txt, File2.txt").</returns>
        public string GetFiles(string sftpPathWithHost)
        {
            // Setup connection
            var uri = CreateUri(sftpPathWithHost);
            var client = Connect(uri);

            // Get file list
            client.ChangeDirectory(uri.AbsolutePath);
            var fileList = client.ListDirectory(client.WorkingDirectory).Where(it => it.IsRegularFile).Select(it => it.FullName);

            // Close connection
            client.Disconnect();
            client.Dispose();

            // Create appropriate return value
            var returnValue = string.Join(", ", fileList).Trim();

            // Log for debugging
            log.Verbose("Files in path {sftpPath}: {@returnValue}", sftpPathWithHost, returnValue);

            // Return necessary values
            return returnValue;
        }

        /// <summary>
        /// Deletes a single file or an entire directory
        /// </summary>
        /// <param name="sftpPath">full path as string</param>
        /// <param name="fileType">File or Directory?</param>
        public void Delete(string sftpPathWithHost, FileType fileType)
        {
            // Setup connection
            var uri = CreateUri(sftpPathWithHost);
            var client = Connect(uri);

            // Check for file or directory and delete
            client.ChangeDirectory("/");

            if (client.Exists(uri.AbsolutePath))
            {
                if (fileType == FileType.Directory)
                {
                    client.DeleteDirectory(uri.AbsolutePath);
                }
                else if (fileType == FileType.File)
                {
                    client.DeleteFile(uri.AbsolutePath);
                }
                else
                {
                    throw new NotImplementedException();
                }

                // Log for debugging
                var statusDescription = client.Exists(uri.AbsolutePath) ? "Not deleted" : "Deleted";
                log.Verbose("Delete {sftpPath} status {StatusDescription}", sftpPathWithHost, statusDescription);
            }

            // Close connection
            client.Disconnect();
            client.Dispose();
        }

        public enum FileType
        {
            File,
            Directory
        }
    }
}