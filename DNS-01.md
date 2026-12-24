# DNS-01 operations and upgrade notes

This document describes the client and plugins in this checkout. Test each combination of plugin, account permissions, resolver and scheduled identity against a staging CA before using it for production renewals.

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
| Aliyun and Tencent DNSPod | Allow zone listing, record creation and deletion, and reading individual records by ID (`DescribeDomainRecordInfo` or `DescribeRecord`). | The plugin verifies the returned ID, name, type and value before deleting a record it created. |
| Amazon Route 53 | Include `route53:ListResourceRecordSets` and allow the required `CREATE` and `DELETE` actions for the challenge TXT names. Review policies that allow only UPSERT. | Changes compare the current set and preserve other values and the existing TTL. Unsupported routing policies are rejected. |
| Arsys | Use the DNS API key of the registered domain. A renewal has one API key, so all of its Arsys names must belong to the domain of that key. | The plugin asks the API to delete the TXT record with the exact name and value that it created. |
| Azure DNS | Allow zone lookup and reading, writing and deleting challenge TXT sets. | Conditional updates preserve unrelated TXT values, metadata and TTL. Cleanup removes confirmed additions only. The plugin retries conflicts against the latest set. If zones in different resource groups have the same name, each of them receives the record, unless a hosted zone is configured. |
| Bunny, Cloudflare and Linode | Allow reading every page of the zone list, reading records and editing TXT records. The most specific matching zone wins. | Cleanup rechecks the original record ID and value in the selected zone. |
| DigitalOcean | Use a token that can read domains and create and delete domain records (`domain:read`, `domain:create` and `domain:delete`). The most specific matching domain wins. | Cleanup rechecks the record ID, name, type and value before deleting a record it created. |
| DNS Made Easy | Allow domain lookup, record listing, creation and deletion. | The plugin adds only missing values. Before deleting a record it created, it rechecks the name, type, ID and value. Avoid editing the same ID during cleanup. |
| DNSExit | Use a dedicated challenge name. The plugin requests an addition with overwriting disabled. | **Manual cleanup.** The [documented delete operation](https://api.dnsexit.com/dns/dns-api/) does not identify a single TXT value. |
| DreamHost | Replace [legacy API keys](https://help.dreamhost.com/hc/en-us/articles/17950447865480-creating-and-managing-api-keys) with a current key that has full access to DNS. The plugin waits up to 15 minutes per [API task](https://developers.dreamhost.com/). | The plugin reads the original zone again and removes the exact TXT value after a confirmed addition. |
| Google Cloud DNS | Allow reading the current TXT set, including `dns.resourceRecordSets.get`, and managing changes in the target zone. | Changes conditionally replace the exact set, preserving unrelated values. |
| GoDaddy v3 | Use the `--godaddytoken` option with a personal access token scoped for `domains.domain:read` and `domains.dns:update`. | The plugin rechecks the returned record ID and value before deletion. Avoid concurrent edits to that same ID between the read and delete. |
| GoDaddy legacy | Existing API key and secret deployments can add records. | The legacy API can only delete every TXT value at a name. The plugin removes the challenge record when its own value is the only one left there. Otherwise it logs a warning and the expired value must be removed manually. Avoid concurrent edits to that name during cleanup. |
| Hetzner Cloud | Allow zone and record set reads, changes to individual records and reading zone actions. | The plugin checks its record comment and uses the add and remove actions for individual values. Leave the comment intact until cleanup. If two zones have the same name, configure the zone ID. |
| IBM NS1 | Use a dedicated name with no existing TXT set. Allow zone listing, record set creation and reads. | **Manual cleanup.** A set ID can cover multiple values. FastACME refuses to replace an existing set or delete the whole set. |
| RFC 2136 | Create a TSIG key for HMAC-SHA256, HMAC-SHA384 or HMAC-SHA512 on the DNS server and allow it to update the challenge TXT names. New renewals use HMAC-SHA256 unless `--tsigkeyalgorithm` names another one. Renewals saved without an algorithm still use HMAC-MD5 and log a warning. The server has to sign its replies with the same key. | The plugin adds and removes only the challenge value. |
| Simply | Allow product and DNS record reads, creation and deletion. | Cleanup checks the returned record ID, full owner and exact TXT value, including at the zone apex. |

Releases after 2.9.1 do not include the Huawei Cloud plugin. [Move affected renewals](docs/getting-started.md#move-away-from-huawei-cloud-dns) before upgrading.

For providers requiring manual cleanup, remove the challenge value after each validation, including a failed attempt. Leaving it in place can block the next renewal. For unattended renewals, choose a provider with automatic value-specific cleanup or delegate the challenge name to one. Avoid editing a record between the plugin's ownership check and deletion.

If the provider may have accepted a write but the client never received confirmation, inspect the exact TXT name and remove only the stale challenge value after validation ends. Keep other values, including pending tokens for other orders. A cleanup error warrants a check even after an order succeeds.

Google Cloud DNS and GoDaddy retry eligible cleanup failures once after a short pause. If Google Cloud DNS does not acknowledge a submitted change, check the TXT record manually. Repeating that delete could remove a recreated value. The Route 53 plugin allows up to five minutes for propagation polling and retains confirmed changes for cleanup after a timeout.

## Resolver policy

FastACME follows at most 16 CNAME links and rejects cycles. CNAME discovery asks the authoritative name servers in turn and fails only when none of them gives an authoritative answer. Pre-validation is enabled by default. If the expected value remains missing after the configured attempts, challenge submission stops. Check the delegation, TTL and authoritative responses before changing the policy.

- `Validation.Dns.PreValidation.RetryCount` and `RetryInterval` control the retry budget and interval in seconds.
- `Validation.Dns.PreValidation.RequireSuccess = false` keeps checks advisory and allows submission after a warning.
- `Validation.Dns.PreValidation.Enabled = false` skips this check entirely. The CA still performs its own validation.
- `Validation.Dns.PropagationDelay` applies once per DNS batch, including confirmed manual DNS changes with pre-validation disabled.

An interactive renewal retry refreshes cached delegation and CNAME answers. When a delegated zone has no reachable IPv4 or IPv6 name server, FastACME uses the configured recursive resolver. A failed script at a delegated destination stops preparation. Verify that destination before retrying.

If one TXT value fails strict pre-validation, only its order stops. Other orders in the batch can proceed. A failed shared provider write stops the whole batch.

## Stored credentials

Legacy acme-dns URLs are normalized on save. Existing registrations are migrated when read or during the explicit configuration protection rewrite. Backups and logs from earlier versions can still contain secrets. Rotate credentials if their confidentiality is uncertain.

A registration is written to a temporary file named `<registration>.json.new` and then moved into place. If the client is interrupted in between, the next run handles a leftover that is more than one minute old. It is removed when the registration itself is intact. When it is the only copy, it is completed if it passes verification. In every other case the client stops and names the file. Confirm that no other FastACME process is running, compare the file with the registration on the acme-dns server and remove it before trying again.

On Windows, verify that the scheduled account can use the configured protection and read the new files. On Unix, new registrations are owner-only. With `Security.EncryptConfig` disabled, stored values use reversible encoding. Restrict access to the directory, backups and service account. Use a supported secret store where available. Avoid putting secret values in shell history, process arguments or issue reports.

## Verification scope

The automated provider tests simulate success, conflicts, missing values and failure responses. These checks cannot establish whether an account has the required permissions or how a live provider handles concurrent operations. Keep the staging and rollback checks above in the deployment plan.
