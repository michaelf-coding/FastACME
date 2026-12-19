// Modified by the FastACME project from simple-acme.
using ACMESharp.Authorizations;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Context;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Any
{
    internal class ManualDns(
        LookupClientProvider dnsClient,
        ILogService log,
        IInputService input,
        ISettings settings) : DnsValidation<Manual>(dnsClient, log, settings)
    {
        private DnsValidationRecord? _confirmed;

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            input.CreateSpace();
            input.Show("Domain", record.Context.Identifier);
            input.Show("Record", record.Authority.Domain);
            input.Show("Type", "TXT");
            input.Show("Content", $"\"{record.Value}\"");
            input.Show("Note", "Some DNS managers add quotes automatically. A single set is needed.");
            if (!await input.Wait("Please press <Enter> after you've created and verified the record"))
            {
                throw new OperationCanceledException("Record creation canceled.");
            }
            _confirmed = record;
            return true;
        }

        public override async Task<bool> PrepareChallenge(ValidationContext context, Dns01ChallengeValidationDetails challenge)
        {
            // Register the confirmed record for cleanup before offering retry or abort.
            await base.PrepareChallenge(context, challenge);
            if (!_settings.Validation.Dns.PreValidation.Enabled)
            {
                return true;
            }

            // Pre-pre-validate, allowing the manual user to correct mistakes
            while (true)
            {
                if (await PreValidate(_confirmed!))
                {
                    return true;
                }
                else
                {
                    input.CreateSpace();
                    input.Show(null, value: "The correct record has not yet been found by the local resolver. That means it's likely the validation attempt will fail, or your DNS provider needs a little more time to publish and synchronize the changes.");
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

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            input.CreateSpace();
            input.Show("Domain", record.Context.Identifier);
            input.Show("Record", record.Authority.Domain);
            input.Show("Type", "TXT");
            input.Show("Content", $"\"{record.Value}\"");
            if (!await input.Wait("Please press <Enter> after you've deleted the record"))
            {
                throw new OperationCanceledException("Record removal was not confirmed.");
            }
        }
    }
}
