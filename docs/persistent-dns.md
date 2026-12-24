# Persistent DNS validation

The `dns-persist-01` method proves control of a domain with one permanent TXT record. You create the record once. Later renewals reuse it, so FastACME needs no access to your DNS provider.

The record names the certificate authority (CA) and is bound to your ACME account. **Anyone who controls the account key can request certificates for the domain while the record exists.** Protect the FastACME data directory and its backups accordingly.

## Availability

The specification is still an [IETF draft](https://datatracker.ietf.org/doc/draft-ietf-acme-dns-persist/), and its record format has changed between revisions. FastACME reads the challenge to determine which format the server expects.

| Server | Account parameter in the record |
| --- | --- |
| Draft 04 | `accountdigest`, a digest of the domain, account key and account URL |
| Drafts 00 and 01, including Google Trust Services | `accounturi`, the account URL in plain text |

Drafts 02 and 03 are not supported. As of December 2026, Google Trust Services offers the method in production. Let's Encrypt has not announced a production date. If the CA does not offer the challenge, validation stops with a message that no challenge of this type is available. A record may have to be replaced when a CA adopts a newer draft.

IP addresses are not supported.

## Create a certificate

In the full options menu, choose **[dns-persist] Verify with a permanent TXT record that you create once**. FastACME lists every missing record and waits while you create them. It then checks that they are visible before answering the challenge.

For an unattended setup, use both options:

```
wacs --source manual --host example.org,*.example.org --validation dns-persist --validationmode dns-persist-01
```

The first unattended run fails if the record is missing. The log contains the name and content to publish. Create the record and run the command again.

A record looks like this:

```
_validation-persist.example.org. IN TXT "ca.example; accountdigest=sha-256/5SQm7n6t...; policy=wildcard"
```

Leave the record in place after validation. FastACME never changes or deletes it. Records for several CAs or accounts can share the same name.

## Wildcards and subdomains

`policy=wildcard` extends a record to wildcard names and to every subdomain. FastACME adds it to the suggested content only if the certificate includes the wildcard. Add it yourself to cover subdomains with one record.

If a name has no usable record, FastACME looks for one with `policy=wildcard` at its parent domains, up to the registrable domain. Draft 04 servers are told which parent to use. Servers with an older draft decide for themselves whether to accept a parent record. If validation fails there, create a record for the exact name. The log shows its content.

## Limit the lifetime of a record

Append `; persistUntil=<timestamp>` to the content, with the expiry date in seconds since January 1, 1970 (UTC). The CA rejects the record after that time. FastACME logs a warning during validation if the record expires within 90 days.

## Share a record through a CNAME

`_validation-persist.<domain>` can be a CNAME. The digest covers the original domain, so the suggested draft 04 content is different for each domain. FastACME also accepts the draft's domain-independent digest, but does not generate it.

## When a record stops working

Replace the record in these situations:

- **A different ACME account.** The test and production endpoints use separate accounts, and so does each CA. Keep a backup of the data directory, because a lost account key requires a new account and new records.
- **A new account key.** This applies to `accountdigest` records.
- **A record that has expired** or no longer matches the format that the CA expects. The log states why a record cannot be used.

To withdraw permission, delete the record. A CA can still use an earlier validation for a limited time. If the account key may be compromised, deactivate the account as well.

## Checks before validation

The [resolver policy](../DNS-01.md#resolver-policy) settings for pre-validation, retries and propagation delay also apply here. With `Validation.Dns.PreValidation.Enabled` set to `false`, an interactive run always shows the record, and an unattended run submits the challenge without looking for it or for a parent record.
