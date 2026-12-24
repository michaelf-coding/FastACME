# Azure Key Vault

[FastACME](../README.md) / Azure Key Vault

The Azure Key Vault plugin can:

- [Store certificates](#store-certificates) in a key vault.
- [Create the private key in the key vault](#keep-the-private-key-in-the-key-vault), so that it never exists on the machine that runs FastACME.
- [Read secrets](#read-secrets-from-the-key-vault), such as passwords and API tokens, from a key vault.

Download `plugin.store.keyvault` from the same release as the pluggable client and [install it next to the executable](getting-started.md#add-a-dns-provider-plugin).

## Sign in to Azure

These options are the same for the Azure DNS and Azure Key Vault plugins.

| Method | Options |
| --- | --- |
| Managed identity | `--azureusemsi`, and `--azureclientid` for a user-assigned identity |
| Client secret | `--azuretenantid`, `--azureclientid` and `--azuresecret` |
| Certificate | `--azuretenantid`, `--azureclientid` and `--azurecertificate`, and `--azurecertificatepassword` for a protected file |

Use a managed identity when FastACME runs on a virtual machine in Azure, because there is no credential to protect or renew.

`--azurecertificate` accepts the path of a `.pfx` file, or of a `.pem` file that contains both the certificate and its private key. On Windows it also accepts the thumbprint of a certificate in the personal store of the machine or the user. Add the public certificate to the app registration in Entra ID. The account that runs the scheduled task needs access to the private key.

For a vault outside the global Azure cloud, set `--azureenvironment` to `AzureChinaCloud` or `AzureUSGovernment`. `--vaultname` accepts the name of the vault or its full address, such as `https://name.vault.azure.net`.

The identity needs these roles on the vault. A vault with access policies needs the corresponding permissions instead.

| Task | Role | Permissions |
| --- | --- | --- |
| Store certificates | Key Vault Certificates Officer | Certificates: Get, Import |
| Create private keys | Key Vault Certificates Officer | Certificates: Get, Create |
| Read secrets | Key Vault Secrets User | Secrets: Get |

## Store certificates

```
wacs --source manual --host www.example.com --store keyvault --vaultname example-vault --certificatename www-example-com --azureusemsi
```

FastACME creates the private key and imports it with the certificate. A renewal adds a new version to the same certificate.

Names in a key vault contain only letters, digits and hyphens. FastACME replaces other characters: `*.example.com` becomes `wildcard-example-com`. Without `--certificatename` it uses the friendly name of the renewal. Choose a name yourself if several renewals use the same vault.

## Keep the private key in the key vault

Add `--csr keyvault` to create the private key in the vault. FastACME gets a certificate request from the vault, orders the certificate and completes it in the vault.

```
wacs --source manual --host www.example.com --csr keyvault --store keyvault --vaultname example-vault --certificatename www-example-com --azureusemsi
```

The renewal must have exactly one Azure Key Vault store. FastACME uses the vault, name and sign-in options of that store. You can add other stores, but they receive the certificate without a private key.

| Option | Effect |
| --- | --- |
| `--keyvaultkeytype` | `rsa` (default) or `ec`. Use `rsa-hsm` or `ec-hsm` for a key in a hardware security module, which requires the premium tier. |
| `--keyvaultexportable` | Allows the private key to be exported from the vault. |
| `--reuse-privatekey` | Keeps the same key when the certificate is renewed. |

The key size and curve are those in the `Csr` section of `settings.json`. A vault supports RSA keys of 2048, 3072 and 4096 bits and the curves P-256, P-384 and P-521. It cannot create a request with the OCSP Must Staple extension.

Services such as App Service and Application Gateway use a copy of the certificate with its private key. They need a certificate with an exportable key.

### Pending requests

A vault allows one pending request for each certificate name. If an order fails, the next run continues with the pending request. FastACME stops if that request is for other names or another type of key. In that case, open the certificate in the Azure portal, delete the pending certificate operation and run the renewal again. This does not affect earlier versions of the certificate.

## Read secrets from the key vault

A reference such as `vault://keyvault/smtp-password` reads the secret `smtp-password` from a key vault. You can use it wherever FastACME accepts a `vault://` reference. Specify the vault in `settings.json`:

```json
"Secrets": {
  "KeyVault": {
    "VaultName": "example-vault",
    "UseManagedIdentity": true
  }
}
```

Without a managed identity, set `TenantId`, `ClientId` and either `ClientSecret` or `Certificate` and `CertificatePassword`. Store the client secret and the certificate password in the local vault and enter a reference such as `vault://json/azure`. The password of a proxy server cannot come from the key vault if FastACME needs the proxy to reach it.

FastACME only reads secrets and always uses the current version. Add, change and delete them with the Azure portal or the Azure CLI. They are not listed under **Manage secrets**.
