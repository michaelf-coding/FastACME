// Modified by the FastACME project from simple-acme.
using ACMESharp.Authorizations;
using PKISharp.WACS.Context;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Any
{
    internal class ManualHttp(
        HttpValidationParameters pars,
        IInputService input,
        string label) : HttpValidation<ManualOptions>(new ManualOptions(), pars)
    {
        protected override Task DeleteFolder(string path) => Task.CompletedTask;
        protected override Task<bool> IsEmpty(string path) => Task.FromResult(true);

        public override async Task<bool> PrepareChallenge(ValidationContext context, Http01ChallengeValidationDetails challenge)
        {
            await PrepareFiles(context, challenge);
            while (true)
            {
                if (await CheckResponse(challenge))
                {
                    return true;
                }
                else
                {
                    input.CreateSpace();
                    input.Show(null, value: "The local HTTP client could not verify the file. Check its path and content, or continue if your network blocks access to the public site.");
                    var options = new List<Choice<bool?>>
                    {
                        Choice.Create<bool?>(null, "Retry check"),
                        Choice.Create<bool?>(true, "Ignore and continue"),
                        Choice.Create<bool?>(false, "Abort")
                    };
                    var chosen = await input.ChooseFromMenu("How would you like to proceed?", options);
                    if (chosen != null)
                    {
                        return chosen.Value;
                    }
                }
            }
        }

        protected override async Task WriteFile(string path, string content)
        {
            input.CreateSpace();
            input.Show("Domain", label);
            input.Show("Path", path);
            input.Show("Content", content);
            input.CreateSpace();
            if (!await input.Wait("Please press <Enter> after you've created and verified the file"))
            {
                throw new OperationCanceledException("File creation canceled.");
            }
        }

        protected override async Task DeleteFile(string path)
        {
            input.CreateSpace();
            input.Show("Domain", label);
            input.Show("Path", path);
            input.CreateSpace();
            if (!await input.Wait("Please press <Enter> after you've deleted the file"))
            {
                throw new OperationCanceledException("File removal was not confirmed.");
            }
        }
    }
}
