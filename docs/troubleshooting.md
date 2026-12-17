# Troubleshooting FastACME

[FastACME](../README.md) / Troubleshooting

First check the executable path, build, account, configuration directory and CA shown at startup. Use a staging configuration and a test name for reproduction.

## Startup and permissions

| Symptom | What to check |
| --- | --- |
| Missing project or filename too long | Use a short checkout path. Run `git -c core.longpaths=true submodule update --init --recursive` in the repository root. Build with the .NET 10 SDK. |
| Test endpoint error | Check `Acme.DefaultBaseUriTest`. With `--test` and no explicit server, a missing or invalid test endpoint stops startup. An explicit `--baseuri` takes precedence. Verify the destination before continuing. |
| Edits to the build template have no effect | Check whether the client already copied settings to `%ProgramData%\FastACME\settings.json`. Review the active file before editing any values. |
| Network check fails | Verify name resolution, the configured directory, proxy and outbound policy for the executable you built. Confirm that HTTPS succeeds under the intended renewal identity. Keep certificate verification enabled. |
| Public suffix list refresh fails | Check connectivity to the configured suffix list source and whether the packaged data file is present. Check the detected zone carefully before making a DNS change. |
| Windows event logger cannot start | A limited user may lack permission to register the FastACME event source. Check console and file logs. Have an administrator review event logging separately. |
| No task configured | Expected during an isolated first run. Enable scheduling only after checking the existing jobs and testing the required permissions. |
| Configuration folder is owned by another account | On Windows the client only uses a configuration folder under `%ProgramData%` when it is owned by the current user, SYSTEM or the Administrators group. Any local account can create folders there, and the owner controls who can change settings, keys and plugins. Review the contents of the folder named in the error. If they are expected, have an administrator run `icacls "<folder>" /setowner *S-1-5-32-544`. Otherwise remove the folder and start again. |
| Service cannot read an exported key on Linux | Private key `.pem` files and `.pfx` archives are created with access for the account that runs the client only. Grant access to the service account from an installation script, or let the service read the files before it drops privileges. |
| Missing renewal or disabled action | Compare the CA, user, client name and configuration root with those used when creating the renewal. A staging configuration can be empty even when production has saved renewals. |

## DNS validation

1. Check the exact challenge name. Inspect the CNAME chain and look for cycles, unexpected targets or delegation to a different zone. A target is only followed when it consists of letters, digits, hyphens and underscores separated by dots.
2. Confirm the expected TXT value on the authoritative servers. A hostname inside a zone can inherit the parent's nameservers without having its own NS records.
3. If the authoritative answer differs from a recursive resolver's answer, check the TTL and wait for cached results to expire. Review the [resolver policy](../DNS-01.md#resolver-policy) before changing retries.
4. If a write timed out, inspect the provider's current records. A request can succeed even if the reply never reaches the client. Preserve values belonging to other orders.

## Collect a useful report

Use [FastACME issues](https://github.com/michaelf-coding/FastACME/issues/new/choose). Include the commit, OS, plugin, expected behavior, observed behavior and a minimal synthetic example. Exclude real domains, credentials, authorization headers, account files, private keys and raw logs. See the [security policy](../SECURITY.md) for confidential reports.
