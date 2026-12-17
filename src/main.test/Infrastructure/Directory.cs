using System.IO;

namespace PKISharp.WACS.UnitTests.Infrastructure
{
    internal class Directory
    {
        public static DirectoryInfo Temp()
        {
            // Path.GetTempPath resolves to %TEMP% on Windows and to a writable
            // directory on other platforms, where %TEMP% is usually not defined.
            var tempPath = new DirectoryInfo(Path.Combine(Path.GetTempPath(), "wacs-test"));
            if (!tempPath.Exists)
            {
                tempPath.Create();
            }
            return tempPath;
        }
    }
}
