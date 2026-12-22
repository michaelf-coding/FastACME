// Modified by the FastACME project from simple-acme.
using ACMESharp.Authorizations;
using ACMESharp.Protocol.Resources;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Context;
using PKISharp.WACS.Plugins.Base.Factories;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Any
{
    [IPlugin.Plugin<
        ManualOptions, PluginOptionsFactory<ManualOptions>,
        ManualValidationCapability, WacsJsonPlugins>
        ("e45d62b9-f9a8-441e-b95f-c5ee0dcd8040",
        "Manual", "Perform validation challenge manually (auto-renew not possible)")]
    internal class Manual(
        LookupClientProvider dnsClient,
        HttpValidationParameters pars,
        IInputService input,
        ILogService log,
        ISettings settings) : IValidationPlugin
    {
        private readonly ChallengeBatch _batch = new();
        private bool _waitForDns;

        /// <summary>
        /// User can prepare multiple challenges before proceeding to validation
        /// </summary>
        public ParallelOperations Parallelism => ParallelOperations.Answer;

        /// <summary>
        /// Have the user choose the challenge type that they want to handle
        /// </summary>
        /// <param name="supportedChallenges"></param>
        /// <returns></returns>
        public async Task<AcmeChallenge?> SelectChallenge(List<AcmeChallenge> supportedChallenges)
        {
            if (supportedChallenges.Count == 1)
            {
                return supportedChallenges[0];
            }
            return await input.ChooseRequired(
                "How would you like to prove that you own the domain?",
                supportedChallenges.OrderBy(c => c.Type, StringComparer.Ordinal), c => Choice.Create(c,
                   c.Type switch
                   {
                       Constants.Dns01ChallengeType => "Create a temporary DNS record",
                       Constants.Http01ChallengeType => "Upload a file",
                       _ => "Unknown (bug?)"
                   }));
        }

        /// <summary>
        /// Prepare a single challenge for validation
        /// </summary>
        /// <param name="context"></param>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        public async Task<bool> PrepareChallenge(ValidationContext context)
        {
            try
            {
                if (context.ChallengeDetails is Dns01ChallengeValidationDetails)
                {
                    var prepared = await _batch.Prepare(new ManualDns(dnsClient, log, input, settings), context);
                    _waitForDns |= prepared;
                    return prepared;
                }
                return context.ChallengeDetails is Http01ChallengeValidationDetails &&
                    await _batch.Prepare(new ManualHttp(pars, input, context.Label), context);
            }
            catch (OperationCanceledException)
            {
                log.Warning("User aborted");
                return false;
            }
        }

        public Task CleanUp()
        {
            _waitForDns = false;
            return _batch.CleanUp();
        }

        public Task Commit()
        {
            // ManualDns already handled the user's retry, ignore or abort decision.
            if (!_waitForDns)
            {
                return Task.CompletedTask;
            }
            _waitForDns = false;
            return ManualDns.WaitForPropagation(log, settings);
        }
    }
}
