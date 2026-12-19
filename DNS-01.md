# DNS-01 operations and upgrade notes

This document covers FastACME 2.8.0. Test each combination of plugin, account permissions, resolver and scheduled identity against a staging CA before using it for production renewals.

## Moving an existing renewal

1. Inventory the current renewal definitions, account key, certificate store, provider registrations, configuration path, service identity and scheduled jobs. Make a protected backup and verify that it can be restored.
2. The executable is still `wacs`, but the default client name changed from `simple-acme` to `FastACME`. The name selects the default data directory and the scheduled job, so a FastACME client with default settings does not see renewals that simple-acme created. Nothing is moved automatically. See [default locations](#default-locations) before starting a second client. Use a separate test configuration and a disposable DNS name.
3. Run a staging order under the intended renewal identity. Verify that the challenge TXT appears, the CA validates it, cleanup completes and unrelated records remain unchanged. Repeat with simultaneous wildcard and base-domain authorizations on the same DNS name.
4. Verify certificate installation and service reload separately. Check that only one scheduled job owns the renewal at cutover. Retain the previous configuration for rollback. Do not open migrated registrations with an older client.

## Default locations

`<server>` is the host name of the ACME directory, for example `acme-v02.api.letsencrypt.org`.

| Item | simple-acme default | FastACME default |
| --- | --- | --- |
| Data directory on Windows | `%ProgramData%\simple-acme\<server>` | `%ProgramData%\FastACME\<server>` |
| Data directory on Linux, privileged | `/usr/share/simple-acme/<server>` | `/usr/share/FastACME/<server>` |
| Data directory on Linux, other users | `~/.local/share/simple-acme/<server>` | `~/.local/share/FastACME/<server>` |
| Windows scheduled task | `simple-acme renew (<server>)` | `FastACME renew (<server>)` |
| Linux cron file in `/etc/cron.daily` | name starts with `simple-acme-` | name starts with `FastACME-` |

Two settings in `settings.json` control these values. `Client.ClientName` sets the name used for the data directory, the scheduled job, the Windows event source and notification messages. `Client.ConfigurationPath` replaces the data directory root and leaves the name unchanged. The renewals, the account key and the acme-dns registrations are stored below the data directory.

To continue existing renewals, stop the old scheduled job and copy the old data directory to the new location. Keep the original as the rollback copy. Pointing `Client.ConfigurationPath` at the old directory also works, but FastACME then rewrites files in place and the older client may no longer be able to read them. In both cases remove or disable the old job once the new one is in place, so that exactly one job owns each renewal.

## Provider requirements

| Provider | Before the first run | Cleanup behavior |
| --- | --- | --- |
| acme-dns | Use a direct HTTPS endpoint without a query or fragment. Supply credentials separately. Fix legacy HTTP URLs before renewal. Redirects are refused. | Verify the registration and CNAME delegation. Protect the registration file as a credential. |
| Amazon Route 53 | Include `route53:ListResourceRecordSets` and allow the required `CREATE` and `DELETE` actions for the challenge TXT names. Review policies that allow only UPSERT. | Changes compare the current set and preserve other values and the existing TTL. Unsupported routing policies are rejected. |
| Azure DNS | Allow zone lookup and reading, writing and deleting challenge TXT sets. | Conditional updates preserve unrelated TXT values, metadata and TTL. Cleanup removes confirmed additions only. The plugin retries conflicts against the latest set. |
| DNS Made Easy | Allow domain lookup, record listing, creation and deletion. | The plugin adds only missing values. Before deleting a record it created, it rechecks the name, type, ID and value. Avoid editing the same ID during cleanup. |
| Google Cloud DNS | Allow reading the current TXT set, including `dns.resourceRecordSets.get`, and managing changes in the target zone. | Changes conditionally replace the exact set, preserving unrelated values. |
| GoDaddy v3 | Use the `--godaddytoken` option with a personal access token scoped for `domains.domain:read` and `domains.dns:update`. | The plugin rechecks the returned record ID and value before deletion. Avoid concurrent edits to that same ID between the read and delete. |
| GoDaddy legacy | Existing API key and secret deployments can add records. | The legacy API can only delete every TXT value at a name. The plugin removes the challenge record when its own value is the only one left there. Otherwise it logs a warning and the expired value must be removed manually. Avoid concurrent edits to that name during cleanup. |

If the provider may have accepted a write but the client never received confirmation, inspect the exact TXT name and remove only the stale challenge value after validation ends. Keep other values, including pending tokens for other orders. A cleanup error warrants a check even after an order succeeds.

The Google Cloud DNS and GoDaddy plugins repeat a failed delete once after a short pause. The Route 53 plugin waits up to five minutes for a change to reach `INSYNC` and then fails the validation, after which cleanup removes the record.

## Resolver policy

FastACME follows at most 16 CNAME links and rejects cycles. CNAME discovery asks the authoritative name servers in turn and fails only when none of them gives an authoritative answer. Pre-validation is enabled by default. If the expected value remains missing after the configured attempts, challenge submission stops. Check the delegation, TTL and authoritative responses before changing the policy.

- `Validation.Dns.PreValidation.RetryCount` and `RetryInterval` control the retry budget and interval in seconds.
- `Validation.Dns.PreValidation.RequireSuccess = false` keeps checks advisory and allows submission after a warning.
- `Validation.Dns.PreValidation.Enabled = false` skips this check entirely. The CA still performs its own validation.

## Stored credentials

Legacy acme-dns URLs are normalized on save. Existing registrations are migrated when read or during the explicit configuration protection rewrite. Backups and logs from earlier versions can still contain secrets. Rotate credentials if their confidentiality is uncertain.

A registration is written to a temporary file named `<registration>.json.new` and then moved into place. If the client is interrupted in between, the next run handles a leftover that is more than one minute old. It is removed when the registration itself is intact. When it is the only copy, it is completed if it passes verification. In every other case the client stops and names the file. Confirm that no other FastACME process is running, compare the file with the registration on the acme-dns server and remove it before trying again.

On Windows, verify that the scheduled account can use the configured protection and read the new files. On Unix, new registrations are owner-only. With `Security.EncryptConfig` disabled, stored values use reversible encoding. Restrict access to the directory, backups and service account. Use a supported secret store where available. Avoid putting secret values in shell history, process arguments or issue reports.

## Verification scope

The automated provider tests simulate success, conflicts, missing values and failure responses. These checks cannot establish whether an account has the required permissions or how a live provider handles concurrent operations. Keep the staging and rollback checks above in the deployment plan.
