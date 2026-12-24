using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System.Text.Json.Serialization;

namespace PKISharp.WACS.Plugins.Base.Options
{
    public class CsrPluginOptions : PluginOptions
    {
        public bool? OcspMustStaple { get; set; }
        public bool? ReusePrivateKey { get; set; }

        /// <summary>
        /// The private key never leaves the system where it is created, so
        /// certificates from this plugin do not include one
        /// </summary>
        [JsonIgnore]
        public virtual bool ExternalKey => false;

        public override void Show(IInputService input)
        {
            if (OcspMustStaple == true)
            {
                input.Show("OcspMustStaple", "Yes");
            }
            if (ReusePrivateKey == true)
            {
                input.Show("ReusePrivateKey", "Yes");
            }
        }
    }
}
