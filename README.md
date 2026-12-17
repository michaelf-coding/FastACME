# FastACME

<!-- Modified by the FastACME project from simple-acme. -->

Issue and renew TLS certificates from the terminal. FastACME can read hostnames from IIS, work from a list you enter or accept an existing certificate signing request. The command is `wacs`.

**[Get started](docs/getting-started.md) · [DNS providers](DNS-01.md) · [Renewals](docs/renewals.md) · [Troubleshooting](docs/troubleshooting.md)**

![FastACME main menu in test mode with options for creating a certificate, managing renewals and opening more options](docs/screenshots/main-menu.png)

**[Release candidate 2.5.0-rc.1](docs/release-checks.md)** is available for evaluation from source. Live provider writes, issuance and unattended renewal still need staging verification. Use a disposable name and a separate configuration.

## Try it on Windows

Install Git and the .NET 10 SDK. On a clean test machine, run these commands in PowerShell. If FastACME is already installed, [check the active settings](docs/getting-started.md#inspect-the-menu) first.

```powershell
git -c core.longpaths=true clone --recurse-submodules https://github.com/michaelf-coding/FastACME.git
Set-Location FastACME
dotnet build src/main/wacs.csproj -c Release -r win-x64
Set-Location src/main/bin/Release/net10.0/win-x64
.\wacs.exe --test --notaskscheduler
```

Choose **M** to explore the certificate options. Press **C** at the source prompt to cancel, then **Q** to quit. Test mode selects the configured staging CA. It can still change DNS and install certificates if you complete an order.

## Why FastACME

- **Keep shared TXT records intact.** The Route 53 and Google Cloud DNS plugins preserve other values and existing TTLs when updating a challenge.
- **Catch DNS problems before submission.** FastACME detects CNAME loops and stops by default if the expected TXT value never appears.
- **Control cleanup.** GoDaddy v3 can remove the record it created. The legacy API path leaves cleanup to the operator.
- **Limit credential exposure.** The acme-dns plugin requires HTTPS. HTTP diagnostics omit URL paths, queries and bodies. Secret command options are masked in client logs.

## Work with an existing installation

Read [the migration checklist](DNS-01.md#moving-an-existing-renewal) before pointing FastACME at existing renewals. The default client name changes where data is stored. Check the scheduled identity, credential protection and active jobs before switching over.

[Report a bug](https://github.com/michaelf-coding/FastACME/issues/new/choose) · [Report a security concern](SECURITY.md) · [Contribute](CONTRIBUTING.md)

FastACME is an independent fork of simple-acme. [Project history and credits](ATTRIBUTION.md) · [Apache License 2.0](LICENSE)
