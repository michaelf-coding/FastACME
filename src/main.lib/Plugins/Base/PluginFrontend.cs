using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.Base
{
    internal class PluginFrontend<TCapability, TOptions>(Plugin meta, IPluginOptionsFactory<TOptions> factory, TCapability capability)
        where TCapability : IPluginCapability
        where TOptions : PluginOptionsBase, new()
    {
        public IPluginOptionsFactory<TOptions> OptionsFactory { get; } = factory;
        public TCapability Capability { get; } = capability;
        public Plugin Meta { get; } = meta;

        internal async Task<State> ConfigurationState(Func<TCapability, State>? check)
        {
            var state = await Capability.ConfigurationState();
            return state.Disabled || check == null ? state : check(Capability);
        }
    }
}
