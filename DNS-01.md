# DNS-01 operations and upgrade notes

This document covers the FastACME development branch. Test each combination of plugin, account permissions, resolver and scheduled identity against a staging CA before using it for production renewals.

## Moving an existing renewal

1. Inventory the current renewal definitions, account key, certificate store, provider registrations, configuration path, service identity and scheduled jobs. Make a protected backup and verify that it can be restored.
2. The executable is still `wacs`. New default settings use `FastACME` as the client name. This affects default paths and job names. Review explicit paths and existing settings before starting a second client. Use a separate test configuration and a disposable DNS name.
3. Run a staging order under the intended renewal identity. Verify that the challenge TXT appears, the CA validates it, cleanup completes and unrelated records remain unchanged. Repeat with simultaneous wildcard and base-domain authorizations on the same DNS name.
4. Verify certificate installation and service reload separately. Check that only one scheduled job owns the renewal at cutover. Retain the previous configuration for rollback. Do not open migrated registrations with an older client.

## Provider requirements

| Provider | Before the first run | Cleanup behavior |
| --- | --- | --- |
| acme-dns | Use a direct HTTPS endpoint without a query or fragment. Supply credentials separately. Fix legacy HTTP URLs before renewal. Redirects are refused. | Verify the registration and CNAME delegation. Protect the registration file as a credential. |
| Amazon Route 53 | Include `route53:ListResourceRecordSets` and allow the required `CREATE` and `DELETE` actions for the challenge TXT names. Review policies that allow only UPSERT. | Changes compare the current set and preserve other values and the existing TTL. Unsupported routing policies are rejected. |
| Google Cloud DNS | Allow reading the current TXT set, including `dns.resourceRecordSets.get`, and managing changes in the target zone. | Changes conditionally replace the exact set, preserving unrelated values. |
| GoDaddy v3 | Use the `--godaddytoken` option with a personal access token scoped for `domains.domain:read` and `domains.dns:update`. | The plugin rechecks the returned record ID and value before deletion. Avoid concurrent edits to that same ID between the read and delete. |
| GoDaddy legacy | Existing API key and secret deployments can add records. | Remove expired challenge values manually. The legacy path cannot safely delete an individual value. |

If the provider may have accepted a write but the client never received confirmation, inspect the exact TXT name and remove only the stale challenge value after validation ends. Keep other values, including pending tokens for other orders. A cleanup error warrants a check even after an order succeeds.

## Resolver policy

FastACME follows at most 16 CNAME links and rejects cycles. Pre-validation is enabled by default. If the expected value remains missing after the configured attempts, challenge submission stops. Check the delegation, TTL and authoritative responses before changing the policy.

- `Validation.Dns.PreValidation.RetryCount` and `RetryInterval` control the retry budget and interval in seconds.
- `Validation.Dns.PreValidation.RequireSuccess = false` keeps checks advisory and allows submission after a warning.
- `Validation.Dns.PreValidation.Enabled = false` skips this check entirely. The CA still performs its own validation.

## Stored credentials

Legacy acme-dns URLs are normalized on save. Existing registrations are migrated when read or during the explicit configuration protection rewrite. Backups and logs from earlier versions can still contain secrets. Rotate credentials if their confidentiality is uncertain.

On Windows, verify that the scheduled account can use the configured protection and read the new files. On Unix, new registrations are owner-only. With `Security.EncryptConfig` disabled, stored values use reversible encoding. Restrict access to the directory, backups and service account. Use a supported secret store where available. Avoid putting secret values in shell history, process arguments or issue reports.

## Verification scope

The automated provider tests simulate success, conflicts, missing values and failure responses. These checks cannot establish whether an account has the required permissions or how a live provider handles concurrent operations. Keep the staging and rollback checks above in the deployment plan.
