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

        internal static async Task WriteBinary(this FileInfo file, Stream content, bool ownerOnly)
        {
            var temporary = Path.Combine(file.DirectoryName!, Path.GetRandomFileName());
            var stream = CreateFile(temporary, ownerOnly, FileOptions.WriteThrough, FileMode.CreateNew);
            try
            {
                using (stream)
                {
                    await content.CopyToAsync(stream);
                    stream.Flush(flushToDisk: true);
                }
                file.Refresh();
                if (file.Exists)
                {
                    // Replace preserves the destination ACL on Windows. On Unix the
                    // new inode carries its own mode, including owner-only for PFX.
                    if (!ownerOnly && !OperatingSystem.IsWindows())
                    {
                        File.SetUnixFileMode(temporary, File.GetUnixFileMode(file.FullName));
                    }
                    File.Replace(temporary, file.FullName, null);
                }
                else
                {
                    File.Move(temporary, file.FullName);
                }
            }
            catch
            {
                File.Delete(temporary);
                throw;
            }
        }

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
        public static FileStream CreateFile(string path, bool ownerOnly, FileOptions options = FileOptions.None) =>
            CreateFile(path, ownerOnly, options, FileMode.Create);

        private static FileStream CreateFile(string path, bool ownerOnly, FileOptions options, FileMode mode)
        {
            var streamOptions = new FileStreamOptions()
            {
                Mode = mode,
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

        internal static void EnsureWriteAvailable(this FileInfo file)
        {
            if (Path.Exists(file.FullName + ".previous") || Path.Exists(file.FullName + ".new"))
            {
                throw new InvalidOperationException($"Write to {file.FullName} aborted because of an earlier failure. Please check the file integrity and reconcile the .new and/or .previous version to continue.");
            }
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
            file.EnsureWriteAvailable();

            file.Refresh();
            var replacing = file.Exists;
            await WriteToDisk(newFile.FullName, content, ownerOnly);
            var verify = await File.ReadAllTextAsync(newFile.FullName);
            if (verify != content)
            {
                throw new InvalidOperationException($"Write to {file.FullName} failed. Please check file integrity and delete the .new version to continue.");
            }
            if (replacing)
            {
                try
                {
                    File.Replace(newFile.FullName, file.FullName, previousFile.FullName, true);
                }
                catch (IOException ex) when (OperatingSystem.IsWindows() && ex.HResult == unchecked((int)0x80070020)
                    && File.Exists(file.FullName) && !Path.Exists(previousFile.FullName))
                {
                    // A sharing violation prevented replacement. Only discard our
                    // exclusively created staging file when no backup was made.
                    newFile.Delete();
                    throw;
                }
                if (ownerOnly && !OperatingSystem.IsWindows())
                {
                    // An existing file is restricted on its next write
                    File.SetUnixFileMode(file.FullName, OwnerOnlyMode);
                }
            }
            else
            {
                try
                {
                    File.Move(newFile.FullName, file.FullName);
                }
                catch
                {
                    // A failed initial rename (for example a directory in the
                    // way) has no previous version to recover or roll back.
                    newFile.Delete();
                    throw;
                }
            }

            // Verify if written content can be read back
            verify = await File.ReadAllTextAsync(file.FullName);
            if (verify == content)
            {
                // Delete backup
                if (replacing) { previousFile.Delete(); }
                return;
            }

            // Verification failed
            if (replacing)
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
            using var fileStream = CreateFile(filePath, ownerOnly, FileOptions.WriteThrough, FileMode.CreateNew);
            var data = fileContent != null ? new UTF8Encoding(true).GetBytes(fileContent) : [];
            await fileStream.WriteAsync(data);
            fileStream.Flush(flushToDisk: true);
        }
    }
}
