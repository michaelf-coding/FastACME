<!-- Modified by the FastACME project from simple-acme. -->

<div align="center">

# FastACME

**Issue and renew TLS certificates from the terminal.**

FastACME is an ACME client for Let's Encrypt and other RFC 8555 certificate authorities.<br>
It reads hostnames from IIS, from a list you enter or from an existing certificate signing request. The command is `wacs`.

[![Release 2.6.1](https://img.shields.io/badge/release-2.6.1-22c55e)](https://github.com/michaelf-coding/FastACME/releases/tag/v2.6.1)
[![.NET 10](https://img.shields.io/badge/.NET-10-512bd4)](https://dotnet.microsoft.com/download/dotnet/10.0)
[![Platforms: Windows and Linux](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux-0ea5e9)](docs/getting-started.md)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-22c55e)](LICENSE)

[Get started](docs/getting-started.md) · [DNS providers](DNS-01.md) · [Renewals](docs/renewals.md) · [Collector](docs/collector.md) · [Troubleshooting](docs/troubleshooting.md)

<img src="docs/screenshots/main-menu.png" width="620" alt="FastACME main menu in test mode with options for creating a certificate, running and managing renewals, more options and quit">

</div>

> [!NOTE]
> **[FastACME 2.6.1](https://github.com/michaelf-coding/FastACME/releases/tag/v2.6.1)** adds optional [certificate reporting and remote renewal](#report-to-your-own-collector). Download it for Windows or Linux from the release page, or build it from source. Run a staging order with a separate configuration before you move existing renewals to FastACME.

## Highlights

| Area | What FastACME does |
| --- | --- |
| **Shared TXT records stay intact** | The Route 53 and Google Cloud DNS plugins preserve other values and existing TTLs when they update a challenge record. |
| **DNS problems surface before submission** | FastACME detects CNAME loops and stops by default if the expected TXT value never appears on the name servers. |
| **Cleanup is explicit** | GoDaddy v3 removes only the record it created. The legacy GoDaddy API path removes its value only when no other value shares the name, and otherwise asks the operator to clean up. |
| **Credential exposure is limited** | The acme-dns plugin requires HTTPS. HTTP diagnostics omit URL paths, queries and bodies. Secret command options are masked in client logs. |
| **Status reports stay under your control** | Reports go only to a collector you run. Remote renewal needs a separate opt-in on each host and cannot create renewals, change validation or read files. |

## Quick start on Windows

Download `FastACME.v2.6.1.win-x64.pluggable.zip` and `SHA256SUMS.txt` from the [release page](https://github.com/michaelf-coding/FastACME/releases/tag/v2.6.1). On a clean test machine, run these commands in PowerShell from the download folder. If FastACME is already installed, [check the active settings](docs/getting-started.md#inspect-the-menu) first.

```powershell
(Get-FileHash .\FastACME.v2.6.1.win-x64.pluggable.zip -Algorithm SHA256).Hash
Expand-Archive .\FastACME.v2.6.1.win-x64.pluggable.zip -DestinationPath .\FastACME
Set-Location .\FastACME
.\wacs.exe --test --notaskscheduler
```

Compare the hash with the matching line in `SHA256SUMS.txt`. To confirm that the archive was built by this repository's release workflow, run `gh attestation verify FastACME.v2.6.1.win-x64.pluggable.zip -R michaelf-coding/FastACME` ([release verification](docs/release-checks.md#verify-a-download)). The [download list](docs/release-checks.md#downloads) describes the other archives.

To build from source instead, install Git and the .NET 10 SDK and run these commands.

```powershell
git -c core.longpaths=true clone --recurse-submodules https://github.com/michaelf-coding/FastACME.git
Set-Location FastACME
dotnet build src/main/wacs.csproj -c Release -r win-x64
Set-Location src/main/bin/Release/net10.0/win-x64
.\wacs.exe --test --notaskscheduler
```

Choose **M** to explore the certificate options. Press **C** at the source prompt to cancel, then **Q** to quit. Test mode selects the configured staging CA. It can still change DNS and install certificates if you complete an order.

To build the client on Linux, follow [Build on Linux](docs/getting-started.md#build-on-linux).

## A look at the client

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
      <p align="center"><b>Pick a validation method.</b> DNS providers appear once their plugins are <a href="docs/getting-started.md#add-a-dns-provider-plugin">built and placed next to the executable</a>.</p>
    </td>
  </tr>
  <tr>
    <td colspan="2">
      <img src="docs/screenshots/acme-dns-https.png" alt="acme-dns server prompt rejecting an http address with the message that acme-dns requires an absolute HTTPS URI without a query or fragment, then asking again">
      <p align="center"><b>Keep acme-dns credentials on HTTPS.</b> The client refuses a plain HTTP endpoint and asks again.</p>
    </td>
  </tr>
</table>

The images show FastACME 2.6.1 output on Linux, rendered in a terminal frame. On Windows the menus also list IIS sources and a scheduled task in place of the cron job.

## Report to your own collector

FastACME can send a daily status report to a [FastACME-Collector](https://github.com/michaelf-coding/FastACME-Collector) that you run. A report lists certificate names, expiry dates, key types and the configured challenge methods. It is signed and encrypted. Private keys, cache passwords, DNS credentials and renewal files stay on the host. Reporting is off by default and runs separately from renewal jobs.

A host can also allow the collector to renew its certificates. You pin the collector's management key on the host, compare its fingerprint and choose what the collector may do. The only action in this version renews a certificate that the host already manages, with the plugins, scripts and credentials configured there. The collector never connects to the host. Each command is signed, travels in the reply to a request the host sends and runs at most once.

<table>
  <tr>
    <td>
      <img src="docs/screenshots/collector-manage.png" alt="The collector manage command asking for the management key, showing its SHA-256 fingerprint for comparison, then asking whether the collector may renew certificates and how often to poll">
      <p align="center"><b>Allow remote renewal.</b> <code>wacs --collector manage</code> pins the management key after you confirm its fingerprint.</p>
    </td>
  </tr>
  <tr>
    <td>
      <img src="docs/screenshots/collector-status.png" alt="The collector status command showing the last acknowledgment, the next scheduled report, the pinned management key fingerprint, the allowed actions, the poll interval and the last command sequence">
      <p align="center"><b>Check the reporter.</b> <code>wacs --collector status</code> shows the last acknowledgment, the next report and what the collector may do.</p>
    </td>
  </tr>
</table>

Reporting needs FastACME 2.6.1 or later and a collector built from the `main` branch of FastACME-Collector. **Pairing sends a report immediately.** The [reporting guide](docs/collector.md) covers a first test with an empty report, the optional Windows or Linux service and [remote renewal](docs/collector.md#let-the-collector-renew-certificates).

## DNS-01 providers

| Provider | Included in the default build | Cleanup |
| --- | --- | --- |
| acme-dns | Yes | Nothing to remove. The registration file is a credential. |
| Amazon Route 53 | Plugin | Removes only the values it added. |
| Google Cloud DNS | Plugin | Removes only the values it added. |
| GoDaddy v3 (personal access token) | Plugin | Removes the record it created after rechecking its ID and value. |
| GoDaddy legacy (API key and secret) | Plugin | Automatic when the challenge value is the only TXT value at the name. Manual otherwise. |
| Your own script | Yes | Defined by the script. |

[Provider requirements and upgrade notes](DNS-01.md) list the permissions each provider needs and the resolver policy. The repository also carries the other provider plugins inherited from simple-acme, such as Azure DNS and Cloudflare. They are unchanged in this release.

## Work with an existing installation

Read [the migration checklist](DNS-01.md#moving-an-existing-renewal) before pointing FastACME at existing renewals. The default client name changes where data is stored. Check the scheduled identity, credential protection and active jobs before switching over.

## Documentation

| Guide | Covers |
| --- | --- |
| [First run on Windows](docs/getting-started.md) | Building, the menus, provider plugins and preparing a staging order |
| [DNS-01 operations](DNS-01.md) | Provider requirements, resolver policy, stored credentials and migration |
| [Renewals](docs/renewals.md) | Inspecting, scheduling, switching over and rolling back |
| [Certificate reporting](docs/collector.md) | Building the client, a first test report, pairing, the reporter service, remote renewal and privacy |
| [Troubleshooting](docs/troubleshooting.md) | Startup, permissions and DNS validation |
| [Release verification](docs/release-checks.md) | Downloads, checksums, reproducing the build and the acceptance checks for 2.6.1 |

## Project

[Report a bug](https://github.com/michaelf-coding/FastACME/issues/new/choose) · [Report a security concern](SECURITY.md) · [Contribute](CONTRIBUTING.md)

FastACME is an independent fork of simple-acme. [Project history and credits](ATTRIBUTION.md) · [Apache License 2.0](LICENSE)
