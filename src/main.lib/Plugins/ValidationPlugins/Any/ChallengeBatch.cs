using PKISharp.WACS.Context;
using PKISharp.WACS.Plugins.Interfaces;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Any
{
    internal sealed class ChallengeBatch
    {
        private readonly ConcurrentQueue<IValidationPlugin> _children = new();

        public Task<bool> Prepare(IValidationPlugin child, ValidationContext context)
        {
            // A confirmed write still needs cleanup if a later check fails or is canceled.
            _children.Enqueue(child);
            return child.PrepareChallenge(context);
        }

        public async Task CleanUp()
        {
            var failures = new List<Exception>();
            while (_children.TryDequeue(out var child))
            {
                try
                {
                    await child.CleanUp();
                }
                catch (Exception ex)
                {
                    failures.Add(ex);
                }
            }
            if (failures.Count > 0)
            {
                throw new AggregateException("Challenge cleanup was incomplete.", failures).Flatten();
            }
        }
    }
}
