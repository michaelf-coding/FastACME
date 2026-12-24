using System.Collections.Generic;

namespace PKISharp.WACS.Configuration.Settings.Types.Secrets
{
    /// <summary>
    /// Settings for secrets in Azure Key Vault
    /// </summary>
    public interface IKeyVaultSecretsSettings
    {
        string? VaultName { get; }
        string? AzureEnvironment { get; }
        bool UseManagedIdentity { get; }
        string? TenantId { get; }
        string? ClientId { get; }
        string? ClientSecret { get; }
        string? Certificate { get; }
        string? CertificatePassword { get; }
    }

    internal class InheritKeyVaultSecretsSettings(IEnumerable<KeyVaultSecretsSettings?> chain) : InheritSettings<KeyVaultSecretsSettings>(chain), IKeyVaultSecretsSettings
    {
        public string? VaultName => Get(x => x.VaultName);
        public string? AzureEnvironment => Get(x => x.AzureEnvironment);
        public bool UseManagedIdentity => Get(x => x.UseManagedIdentity) ?? false;
        public string? TenantId => Get(x => x.TenantId);
        public string? ClientId => Get(x => x.ClientId);
        public string? ClientSecret => Get(x => x.ClientSecret);
        public string? Certificate => Get(x => x.Certificate);
        public string? CertificatePassword => Get(x => x.CertificatePassword);
    }

    public class KeyVaultSecretsSettings
    {
        [SettingsValue(
            Description = "Name or full address of the Azure Key Vault with secrets for references like <code>vault://keyvault/name</code>. " +
            "Requires the Azure Key Vault plugin.")]
        public string? VaultName { get; set; }

        [SettingsValue(
            Default = "AzureCloud",
            Description = "Azure environment of the vault: <code>AzureCloud</code>, <code>AzureChinaCloud</code> or <code>AzureUSGovernment</code>.")]
        public string? AzureEnvironment { get; set; }

        [SettingsValue(
            Default = "false",
            Description = "Sign in with the managed identity of the machine.")]
        public bool? UseManagedIdentity { get; set; }

        [SettingsValue(Description = "Directory (tenant) identifier. Not needed for a managed identity.")]
        public string? TenantId { get; set; }

        [SettingsValue(Description = "Application (client) identifier, or the identifier of a user-assigned managed identity.")]
        public string? ClientId { get; set; }

        [SettingsValue(
            SubType = "secret",
            Description = "Client secret of the application. Use a reference to another vault, e.g. <code>vault://json/azure</code>.")]
        public string? ClientSecret { get; set; }

        [SettingsValue(
            Description = "Certificate to sign in with instead of a client secret. Path to a .pfx or .pem file with the private key, " +
            "or on Windows the thumbprint of a certificate in the personal store.")]
        public string? Certificate { get; set; }

        [SettingsValue(
            SubType = "secret",
            Description = "Password of the certificate file. Use a reference to another vault, e.g. <code>vault://json/azure</code>.")]
        public string? CertificatePassword { get; set; }
    }
}
