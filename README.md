<!-- Modified by the FastACME project from simple-acme. -->

<div align="center">

# FastACME

**Issue and renew TLS certificates on Windows and Linux.**

[Download FastACME](https://github.com/michaelf-coding/FastACME/releases) · [Verify a download](docs/release-checks.md#verify-a-download) · [Quick start](#quick-start) · [Upgrade](docs/getting-started.md#upgrade-an-existing-installation) · [DNS providers](#dns-01-providers) · [FastACME Collector](https://github.com/michaelf-coding/FastACME-Collector)

</div>

FastACME is a command-line client for Let's Encrypt and other ACME certificate authorities. Run `wacs` to select names from IIS bindings on Windows, enter a list of hostnames or use an existing certificate signing request (CSR). Choose how to prove domain ownership and where to install the certificate. FastACME saves those choices for scheduled renewals.

Each host can run independently. For a shared view of expiry dates, [report to your own collector](#report-to-your-own-collector). You decide separately on each host whether to allow renewal and update requests.

<div align="center">

<img src="docs/screenshots/main-menu.png" width="620" alt="FastACME main menu in test mode with options for creating a certificate, running and managing renewals, more options and quit">

</div>

## Quick start

This guide targets the release candidate [FastACME 2.10.0-rc.1](docs/release-notes/2.10.0-rc.1.md), which is meant for testing. For production, use [FastACME 2.9.1](https://github.com/michaelf-coding/FastACME/tree/v2.9.1#quick-start) and the guide in its release tag. For an existing installation, start with the [upgrade checklist](docs/getting-started.md#upgrade-an-existing-installation).

1. [Download a self-contained ZIP](https://github.com/michaelf-coding/FastACME/releases) and `SHA256SUMS.txt`. Choose Windows (`win-x64`, `win-x86`, `win-arm64`) or Linux (`linux-x64`, `linux-arm64`). The **pluggable** build loads external plugins. The smaller **trimmed** build includes only built-in plugins.
2. [Verify each download](docs/release-checks.md#verify-a-download) before extracting it. For releases with per-file attestations, verify the archive and checksum file against the release tag. Always compare the archive's SHA-256 digest with its entry in `SHA256SUMS.txt`. FastACME 2.6.0 provides checksums only.
3. Extract the ZIP into a new directory on a test machine. If FastACME already manages certificates there, [check the active settings](docs/getting-started.md#inspect-the-menu) first. A new directory can still use the machine's existing configuration.

Run the command for your platform from the extracted directory.

**Windows PowerShell**

```powershell
.\wacs.exe --test --notaskscheduler
```

**Linux**

On minimal systems, install the [native ICU and OpenSSL libraries](docs/getting-started.md#linux-prerequisites) before running the client.

```sh
chmod +x ./wacs
./wacs --test --notaskscheduler
```

Confirm that the startup address points to the staging CA. Choose **M** for full options. To explore without placing an order, press **C** at the source prompt, then **Q** at the main menu.

> [!IMPORTANT]
> `--test` selects the configured test CA. `--notaskscheduler` skips automatic scheduling. Completing a [staging order](docs/getting-started.md#prepare-a-staging-order) can still change DNS records, install a certificate and run installation scripts.

## Issue and renew a certificate

Choose HTTP-01, DNS-01 or TLS-ALPN-01 for validation. For a wildcard such as `*.example.org`, use DNS-01. If your CA supports it, [persistent DNS validation](docs/persistent-dns.md) needs only one permanent TXT record and no DNS credentials. Test the installation on a non-production name before scheduling renewal.

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/screenshots/certificate-source.png" alt="Source prompt offering manual host name entry, an existing CSR and an abort command">
      <p align="center"><b>Choose a source.</b> Enter host names, or hand over a CSR created elsewhere.</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshots/more-options.png" alt="More options menu with secrets, global validation options, scheduling, notifications, account, configuration protection and updates">
      <p align="center"><b>Manage the installation.</b> Secrets, scheduling, notifications and configuration protection.</p>
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <img src="docs/screenshots/validation-methods.png" alt="Validation method list with HTTP, DNS, TLS-ALPN and script options, including GoDaddy, Google Cloud DNS, Route 53 and acme-dns">
      <p align="center"><b>Pick a validation method.</b> DNS providers appear once their plugins are <a href="docs/getting-started.md#add-a-dns-provider-plugin">installed next to the executable</a>.</p>
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <img src="docs/screenshots/acme-dns-https.png" alt="acme-dns server prompt rejecting an http address with the message that acme-dns requires an absolute HTTPS URI without a query or fragment, then asking again">
      <p align="center"><b>Keep acme-dns credentials on HTTPS.</b> The client refuses a plain HTTP endpoint and asks again.</p>
    </td>
  </tr>
</table>

The screenshots show the Linux menus. Windows also offers IIS sources and uses Task Scheduler in place of cron.

Use **A** to inspect saved renewals and **R** to run those due. Before switching to production, [test the scheduled job](docs/renewals.md#exercise-the-scheduled-path-in-staging) under the account that will run it and check the certificate your service presents. If you are migrating from simple-acme, [review the data paths and existing schedules](DNS-01.md#moving-an-existing-renewal) first.

## DNS-01 providers

By default, FastACME checks that the expected TXT value is visible before submitting the challenge. It detects CNAME loops and stops if the value never appears. For external providers, [install the matching plugin](docs/getting-started.md#add-a-dns-provider-plugin) from the same release beside the pluggable client.

| Provider | Packaging | Handling of challenge records |
| --- | --- | --- |
| acme-dns | Built in | Requires HTTPS. Keep the registration file private. |
| Custom script | Built in | Your script creates and removes the TXT value. |
| Amazon Route 53, Azure DNS, Google Cloud DNS | Separate plugins | Preserve existing TXT values and TTLs. Remove only the challenge values they added. |
| DNS Made Easy | DNS Made Easy plugin | Checks the name, type, ID and value before removing a record it created. |
| GoDaddy v3 | GoDaddy plugin | Checks the record ID and value again before deleting the record. |
| GoDaddy legacy | GoDaddy plugin | Requires manual cleanup when another TXT value shares the name. |

See [provider permissions and resolver settings](DNS-01.md#provider-requirements).

## Keep FastACME up to date

FastACME checks once a day for a newer release and tells you in the main menu, in the log and by email if notifications are configured. The check downloads [signed release information](docs/updates.md#update-notifications) from `github.com`, sends nothing about your certificates and never installs anything by itself.

Choose the update in the main menu, or run the command as administrator or root. On Linux, use `sudo ./wacs`.

```
wacs --update
```

The update verifies the signature of the release and every file, replaces the client and its plugins together and tests the new version. Settings, renewals, pairing and scheduled jobs stay as they are. Before confirming, back up the installation and configuration. **The update from 2.9.0 to 2.9.1 does not support automatic rollback.** Keep the old client and matching plugins for [recovery](docs/updates.md#recover-an-interrupted-update).

A paired host can also let its collector [start the update](docs/updates.md#start-the-update-from-the-collector), one host at a time or several together. Versions before 2.9.0 need a [manual upgrade](docs/getting-started.md#upgrade-an-existing-installation) first.

## Report to your own collector

[FastACME Collector](https://github.com/michaelf-coding/FastACME-Collector) shows the latest certificate inventory from each paired host. Reporting is available in FastACME 2.6 and later. It is off by default and runs separately from scheduled renewals.

For the `wacs` commands below, use `.\wacs.exe` in elevated PowerShell or `sudo ./wacs` on Linux from the client directory.

**Reporting only.** [Pair the host](docs/collector.md#pair-a-machine) with `wacs --collector setup`. **Setup sends a signed, encrypted report immediately.** It includes names, expiry dates, key types and challenge methods. Certificate private keys and DNS credentials stay on the host. Enable the reporter service or run `wacs --collector run` for daily updates. Use `wacs --collector status` to check the last acknowledgment.

**Optional remote renewals and updates.** Run `wacs --collector manage` on the paired host and verify the management key fingerprint. If you enable `renew`, the host accepts signed requests to run an existing renewal by ID. [Forced runs](docs/collector.md#what-you-allow) can start before the certificate is due. The host fetches commands in replies to its own requests and runs the renewal with the locally configured plugins, credentials and scripts. If you enable `update`, the host also accepts signed requests to [install the latest FastACME release](docs/updates.md#start-the-update-from-the-collector), which it downloads and verifies itself. Use `wacs --collector manage --off` to return to reporting only.

On Linux with systemd, the reporter hands signed requests to a [separate action service](docs/collector.md#the-reporter-service-with-management-on). For an existing pairing, [upgrade Collector to 1.4.0 first](docs/collector.md#upgrade-a-paired-host). Keep the pairing. If you rotate reporting keys, [confirm the switch](docs/collector.md#collector-key-changes) before retiring the old key.

<table>
  <tr>
    <td>
      <img src="docs/screenshots/collector-manage.png" alt="The administrator confirms the SHA-256 fingerprint, allows signed requests to run existing renewals and to update FastACME, declines new major versions and accepts the 15-minute poll interval.">
      <p align="center"><b>Allow remote actions.</b> <code>wacs --collector manage</code> pins the management key after you confirm its fingerprint. The example key is shortened.</p>
    </td>
  </tr>
  <tr>
    <td>
      <img src="docs/screenshots/collector-status.png" alt="Reporter status shows the client ID, last acknowledgment, next scheduled attempt and pinned fingerprint. The allowed actions are renew and update, the poll interval is 15 minutes and the last consumed sequence is 0.">
      <p align="center"><b>Check the reporter.</b> <code>wacs --collector status</code> shows the client ID, the reporting schedule and what the collector may do.</p>
    </td>
  </tr>
</table>

## Documentation

- [Build on Windows](docs/getting-started.md#build-the-client) or [Linux](docs/getting-started.md#build-on-linux) with Git, the pinned submodules and the [SDK specified in global.json](global.json).
- [Release verification](docs/release-checks.md) covers downloads, checksums and reproducing the build.
- [Your first certificate](docs/first-certificate.md) follows one order from the menu to the scheduled renewal. [Unattended use](docs/unattended.md) covers the same order from the command line.
- [Persistent DNS validation](docs/persistent-dns.md) covers the permanent TXT record for `dns-persist-01`.
- [DNS-01 operations](DNS-01.md) and [renewals](docs/renewals.md) cover configuration, migration and rollback.
- [Merkle Tree Certificates and ML-DSA keys](docs/merkle-tree-certificates.md) covers post-quantum certificates in staging and their limits.
- [Updates](docs/updates.md) cover the daily check, one-step updates and going back to the previous version.
- [Group Policy](docs/group-policy.md) manages the settings of all machines in a Windows domain.
- [Azure Key Vault](docs/azure-key-vault.md) stores certificates, private keys and secrets.
- [Notifications](docs/notifications.md) cover email, scripts and webhooks.
- [Certificate reporting](docs/collector.md) includes a first test with an empty report, service setup, remote renewals and remote updates.
- [Troubleshooting](docs/troubleshooting.md) covers startup, permissions, DNS validation and [script parameters](docs/troubleshooting.md#scripts).

## Project

[Report a bug](https://github.com/michaelf-coding/FastACME/issues/new/choose) · [Report a security concern](SECURITY.md) · [Contribute](CONTRIBUTING.md)

FastACME is an independent fork of simple-acme. [Project history and credits](ATTRIBUTION.md) · [Apache License 2.0](LICENSE)
