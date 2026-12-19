// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Any
{
    class ScriptValidationCapability(Target target, ScriptOptions? options = null) : AnyValidationCapability(target) 
    {
        // Before configuration the user can still choose either type.
        public override IEnumerable<string> ChallengeTypes => options == null
            ? [Constants.Dns01ChallengeType, Constants.Http01ChallengeType]
            : [options.ChallengeType ?? Constants.Dns01ChallengeType];
        public override Task<State> ExecutionState() => options?.ChallengeType == Constants.Http01ChallengeType ?
            (new HttpValidationCapability(Target)).ExecutionState() :
            (new DnsValidationCapability(Target)).ExecutionState();
    }
}
