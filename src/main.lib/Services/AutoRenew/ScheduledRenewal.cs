using System;

namespace PKISharp.WACS.Services
{
    internal static class ScheduledRenewal
    {
        internal static string Arguments(Uri endpoint, bool test, Func<string, string> quote) =>
            $"--renew --baseuri {quote(endpoint.AbsoluteUri)}" + (test ? " --test --closeonfinish" : "");
    }
}
