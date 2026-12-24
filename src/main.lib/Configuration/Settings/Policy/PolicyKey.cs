using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Runtime.Versioning;

namespace PKISharp.WACS.Configuration.Settings.Policy
{
    /// <summary>
    /// Copy of a registry key with all values and subkeys
    /// </summary>
    internal sealed class PolicyKey
    {
        /// <summary>
        /// Location of the machine policies. Only administrators can write
        /// here and Windows shares the key between 32-bit and 64-bit programs.
        /// </summary>
        public const string Path = @"SOFTWARE\Policies\FastACME";

        /// <summary>
        /// The settings are only a few levels deep
        /// </summary>
        private const int MaxDepth = 10;

        public Dictionary<string, object?> Values { get; init; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, PolicyKey> Keys { get; init; } = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Read the policies of this machine, returns null when there are none
        /// </summary>
        [SupportedOSPlatform("windows")]
        public static PolicyKey? ReadMachine()
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hive.OpenSubKey(Path);
            return key == null ? null : Read(key);
        }

        [SupportedOSPlatform("windows")]
        internal static PolicyKey Read(RegistryKey key, int depth = 0)
        {
            var ret = new PolicyKey();
            foreach (var name in key.GetValueNames())
            {
                // Skip the unnamed default value
                if (name.Length > 0)
                {
                    ret.Values[name] = key.GetValue(name);
                }
            }
            if (depth < MaxDepth)
            {
                foreach (var name in key.GetSubKeyNames())
                {
                    using var child = key.OpenSubKey(name);
                    if (child != null)
                    {
                        ret.Keys[name] = Read(child, depth + 1);
                    }
                }
            }
            return ret;
        }
    }
}
