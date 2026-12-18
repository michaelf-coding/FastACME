// Modified by the FastACME project from simple-acme.
using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;

namespace PKISharp.WACS.Extensions
{
    public static class FileInfoExtensions
    {
        /// <summary>
        /// File mode for files that hold private keys or other secrets on
        /// platforms that use Unix permissions
        /// </summary>
        public const UnixFileMode OwnerOnlyMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        public static async Task SafeWrite(string path, string? content, bool ownerOnly = false)
        {
            var newFile = new FileInfo(path);
            await newFile.SafeWrite(content, ownerOnly);
        }

        /// <summary>
        /// Create or truncate a file for writing. With <paramref name="ownerOnly"/> the
        /// file is only accessible to the account that runs the program on platforms
        /// that use Unix permissions. Windows relies on the ACL of the parent folder.
        /// </summary>
        /// <param name="path"></param>
        /// <param name="ownerOnly"></param>
        /// <param name="options"></param>
        /// <returns></returns>
        public static FileStream CreateFile(string path, bool ownerOnly, FileOptions options = FileOptions.None)
        {
            var streamOptions = new FileStreamOptions()
            {
                Mode = FileMode.Create,
                Access = FileAccess.Write,
                Share = FileShare.None,
                BufferSize = 4096,
                Options = options
            };
            if (!ownerOnly || OperatingSystem.IsWindows())
            {
                return new FileStream(path, streamOptions);
            }
            streamOptions.UnixCreateMode = OwnerOnlyMode;
            var stream = new FileStream(path, streamOptions);
            try
            {
                // The create mode does not apply to a file that already existed
                File.SetUnixFileMode(stream.SafeFileHandle, OwnerOnlyMode);
            }
            catch
            {
                stream.Dispose();
                throw;
            }
            return stream;
        }

        /// <summary>
        /// Safely write a file to disk
        /// </summary>
        /// <param name="file"></param>
        /// <param name="content"></param>
        /// <param name="ownerOnly">Restrict access to the current account, for private keys and other secrets</param>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        public static async Task SafeWrite(this FileInfo file, string? content, bool ownerOnly = false)
        {
            var newFile = new FileInfo(file.FullName + ".new");
            var previousFile = new FileInfo(file.FullName + ".previous");
            // Detect previously failed writes and abort on incomplete transaction
            if (previousFile.Exists || newFile.Exists)
            {
                throw new InvalidOperationException($"Write to {file.FullName} aborted because an earlier failure. Please check the file integrity and delete .new and/or .previous version to continue.");
            }

            string? verify;
            file.Refresh();
            if (file.Exists)
            {
                await WriteToDisk(newFile.FullName, content, ownerOnly);
                verify = await File.ReadAllTextAsync(newFile.FullName);
                if (verify != content)
                {
                    throw new InvalidOperationException($"Write to {file.FullName} failed. Please check file integrity and delete the .new version to continue.");
                }
                File.Replace(newFile.FullName, file.FullName, previousFile.FullName, true);
                if (ownerOnly && !OperatingSystem.IsWindows())
                {
                    // An existing file is restricted on its next write
                    File.SetUnixFileMode(file.FullName, OwnerOnlyMode);
                }
            }
            else
            {
                await WriteToDisk(file.FullName, content, ownerOnly);
            }

            // Verify if written content can be read back
            verify = await File.ReadAllTextAsync(file.FullName);
            if (verify == content)
            {
                // Delete backup
                File.Delete(file.FullName + ".previous");
                return;
            }

            // Verification failed
            if (file.Exists)
            {
                throw new InvalidOperationException($"Overwrite of {file.FullName} failed. A backup should be available in .previous version.");
            }
            else
            {
                throw new InvalidOperationException($"Write to {file.FullName} failed");
            }
        }

        /// <summary>
        /// Make sure file is fully flushed to disk
        /// </summary>
        /// <param name="filePath"></param>
        /// <param name="fileContent"></param>
        /// <param name="ownerOnly"></param>
        /// <returns></returns>
        private static async Task WriteToDisk(string filePath, string? fileContent, bool ownerOnly)
        {
            using var fileStream = CreateFile(filePath, ownerOnly, FileOptions.WriteThrough);
            var data = fileContent != null ? new UTF8Encoding(true).GetBytes(fileContent) : [];
            await fileStream.WriteAsync(data);
            await fileStream.FlushAsync();
            await fileStream.DisposeAsync();
        }
    }
}
