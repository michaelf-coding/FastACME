// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Any
{
    internal partial class ScriptHttp(
        Script parent,
        string identifier,
        HttpValidationParameters pars,
        string value) : HttpValidation<ManualOptions>(new ManualOptions(), pars)
    {
        internal const string DefaultPrepareArguments = "prepare {Identifier} {Path} {Token}";
        internal const string DefaultCleanupArguments = "cleanup {Identifier} {Path} {Token}";

        protected override Task DeleteFolder(string path) => Task.CompletedTask;
        protected override Task<bool> IsEmpty(string path) => Task.FromResult(true);

        protected override async Task WriteFile(string path, string content)
        {
            if (!await parent.Create(identifier, path, content))
            {
                throw new InvalidOperationException("The HTTP challenge preparation script failed.");
            }
        }

        protected override Task DeleteFile(string path) => parent.Delete(identifier, path, value);

        internal static Dictionary<string, string?> ReplaceTokens(string identifier, string path, bool censor, string token)
        {
            return new Dictionary<string, string?>
            {
                { "Identifier", identifier },
                { "Path", path },
                { "FileName", Path.GetFileName(path) },
                { "Token", censor ? "***" : token }
            };
        }

        internal static void ExplainReplacements(IInputService input)
        {
            input.Show("{Identifier}", "Identifier that is being validated, e.g. sub.example.com");
            input.Show("{Path}", "Relative URI that will be requested");
            input.Show("{FileName}", "Name of the file that will be requested");
            input.Show("{Token}", "Expected response content");
            input.Show("{vault://json/key}", "Secret from the vault");
        }
    }
}
