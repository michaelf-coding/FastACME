# First run on Windows and Linux

[FastACME](../README.md) / Getting started

For an existing installation, use the [upgrade checklist](#upgrade-an-existing-installation). For a first test, use a separate machine or VM. You can inspect the menus without an account key, DNS token or real domain.

## Use the Windows installer

Releases after 2.9.1 include `FastACME.v<version>.win-x64-setup.exe` and `FastACME.v<version>.win-arm64-setup.exe` for 64-bit Windows 10 version 1607, Windows Server 2016 or later. [Verify the file](release-checks.md#verify-a-download), then run it and approve the administrator prompt.

Setup installs the pluggable client in `Program Files\FastACME`, lets you choose [plugins](#add-a-dns-provider-plugin) and adds `wacs` to the system `PATH`. It does not contact a CA. Continue with [Inspect the menu](#inspect-the-menu) from an elevated prompt.

- **Upgrade.** Run the installer of the new version, or use [`wacs --update`](updates.md#install-an-update). Setup updates every plugin that is already installed, keeps `settings.json` and restarts the reporter service if it was running. It stops if FastACME is running or if a newer version is installed.
- **Add a plugin.** Run the installer of the installed version again and select the plugin.
- **Move from an archive.** Existing files in `Program Files\FastACME` are upgraded in place. For another folder, follow the [upgrade checklist](#upgrade-an-existing-installation).
- **Remove.** Use **Installed apps** in Windows. This removes the program, the reporter service and the scheduled tasks of this installation, so renewals stop. Certificates, settings and renewals are kept. After a new installation, run `wacs --setuptaskscheduler` to schedule them again.

For an unattended installation, use these options. Component names are `dns\<name>`, `http\<name>` and `store\<name>`, with the last part of the plugin archive name.

```powershell
.\FastACME.v<version>.win-x64-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /COMPONENTS="dns\route53,store\keyvault"
```

Add `/MERGETASKS="!path"` to leave the `PATH` unchanged and `/LOG="setup.log"` to write a log. Exit code 0 means success.

## Use a release archive

Choose a [published release](https://github.com/michaelf-coding/FastACME/releases). These examples target the release candidate 2.10.0-rc.1. For production, use the latest stable release. If the candidate is not listed yet, use the guide for the version you downloaded.

1. Select a [client ZIP](release-checks.md#downloads) for your platform. Choose `pluggable` for external plugins or `trimmed` for built-in plugins only.
2. [Verify the files](release-checks.md#verify-a-download) before extracting them into a new directory.
3. On Linux, check the [native dependencies](#linux-prerequisites) and run `chmod +x ./wacs` in the extracted directory. Continue with [Inspect the menu](#inspect-the-menu).

## Linux prerequisites

Self-contained builds include the .NET runtime. Minimal Linux installations may still need the native ICU (`libicu`) and OpenSSL (`libssl`) libraries. Install the packages for your distribution and version before running `wacs`. Microsoft lists the dependencies for [Debian](https://learn.microsoft.com/en-us/dotnet/core/install/linux-debian#dependencies) and [Ubuntu](https://learn.microsoft.com/en-us/dotnet/core/install/linux-ubuntu-install).

## Build the client

For a source build, install Git and the .NET SDK pinned in [global.json](../global.json) for your checkout. The 2.10.0-rc.1 tag uses SDK 10.0.405. On Windows, run these commands in PowerShell.

```powershell
git -c core.longpaths=true clone --recurse-submodules https://github.com/michaelf-coding/FastACME.git
Set-Location FastACME
git submodule status
dotnet build src/main/wacs.csproj -c Release -r win-x64
Set-Location src/main/bin/Release/net10.0/win-x64
```

Use a short checkout path on Windows. The clone command enables long paths for this invocation because the parser submodule contains deeply nested tests. A leading minus on a submodule entry means the source is missing. Run `git -c core.longpaths=true submodule update --init --recursive` in the repository root and build again. Keep the build output together. The executable loads adjacent libraries and resources. Back up any edited settings before rebuilding.

### Build on Linux

Check the [Linux prerequisites](#linux-prerequisites) and install Git and the same SDK. Use `linux-arm64` in both paths on 64-bit ARM.

```bash
git clone --recurse-submodules https://github.com/michaelf-coding/FastACME.git
cd FastACME
dotnet build src/main/wacs.csproj -c Release -r linux-x64
cd src/main/bin/Release/net10.0/linux-x64
```

On Linux a privileged user normally uses `/usr/share/FastACME`. A cron job takes the place of the Windows scheduled task.

## Inspect the menu

To check the build before connecting to a CA, run `.\wacs.exe --config --notaskscheduler` on Windows or `./wacs --config --notaskscheduler` on Linux. Check `SoftwareVersion` and `Pluggable` in the local JSON output. Keep the output private. The interactive commands below check CA connectivity.

**Check existing settings first.** The Windows x64 build above can reuse `%ProgramData%\FastACME\settings.json` across build directories. On first run it can copy the template from the build output to that location. If the file already exists, changing the template may have no effect. Check `Client.ConfigurationPath`, `Client.LogPath` and `Acme.DefaultBaseUriTest` in the active configuration. Use a separate test machine or VM if an existing installation manages live certificates.

**Windows PowerShell**

```powershell
.\wacs.exe --test --notaskscheduler
```

**Linux**

```sh
./wacs --test --notaskscheduler
```

Confirm the startup address points to the expected staging CA. The supplied test settings use the Let's Encrypt staging directory. An explicit `--baseuri` overrides this choice, even with `--test`. The client checks connectivity at startup. The scheduler flag suppresses automatic task setup. Test mode still permits real DNS changes and local installation.

Choose **M** at the main menu to select how FastACME gets the names for a certificate.

![Source prompt in test mode offering manual host name entry, an existing CSR and an abort command](screenshots/certificate-source.png)

The image shows the prompt on Linux. On Windows the list starts with the IIS binding sources, which are disabled when IIS is not installed or the account cannot read it.

| Source | When to use it |
| --- | --- |
| IIS bindings (Windows) | IIS defines the hostnames and the account has access to those bindings. Check the selected sites before proceeding. |
| Manual | You want an explicit set of names independent of a web server. |
| Existing CSR | Another system created the request and controls its private key. Keep the key on that system. |

To leave without starting an order, press **C** here and **Q** at the main menu. Use `.\wacs.exe --test --help --closeonfinish` for the options available in this build.

## Add a DNS provider plugin

The default build includes acme-dns and script validation. Other DNS providers, including Amazon Route 53, Google Cloud DNS and GoDaddy, are separate projects under `src/plugin.validation.dns.*`.

**Release archive.** [Verify](release-checks.md#verify-a-download) and extract the plugin from the same release next to your pluggable client. For example, the Route 53 archive for 2.10.0-rc.1 is `plugin.validation.dns.route53.v2.10.0-rc.1.zip`.

**Windows source build.** From the repository root, publish the plugin and copy the files that the build output does not already contain. This example adds Route 53.

```powershell
dotnet publish src/plugin.validation.dns.route53/wacs.validation.dns.route53.csproj -c Release -o src/plugin.validation.dns.route53/bin/publish
robocopy src\plugin.validation.dns.route53\bin\publish src\main\bin\Release\net10.0\win-x64 /E /XC /XN /XO
```

The `robocopy` switches skip files that already exist, so the client's own libraries are left untouched. An exit code below 8 means the copy succeeded. Use `wacs.validation.dns.googledns.csproj` or `wacs.validation.dns.godaddy.csproj` in the matching project directory for the other providers.

Start the client again and choose **M**. After you select a source, the provider appears in the validation list.

![Validation method list with HTTP, DNS, TLS-ALPN and script options, including GoDaddy, Google Cloud DNS, Route 53 and acme-dns](screenshots/validation-methods.png)

Build plugins from the same commit as the client. Review the [provider requirements](../DNS-01.md#provider-requirements) before the first order.

## Prepare a staging order

1. Choose a name in a zone you control. Use a test zone where possible. Wildcard names require DNS validation.
2. Check that the intended validation plugin is present. External providers require a compatible plugin build. See the [provider table](../DNS-01.md#provider-requirements).
3. Review the validation method, certificate store and installation steps. For a first test use isolated storage and avoid live service bindings.
4. If you continue, inspect the validation result, confirm the expected certificate names and check cleanup. Staging certificates are for testing. Keep them out of production trust stores.

Continue with [your first certificate](first-certificate.md) and [renewals](renewals.md), or [diagnose startup errors](troubleshooting.md).

## Upgrade an existing installation

From version 2.9.0, FastACME can [install updates itself](updates.md#install-an-update). Use this checklist for older versions, for a move from simple-acme and for releases that need manual steps.

Check the [installation and configuration folder requirements](troubleshooting.md#startup-and-permissions) before updating the scheduled task or cron job. A manually launched client may run under a different identity from the one used for automatic renewal.

**Before upgrading from 2.7.1 or earlier**, check that [installation scripts](troubleshooting.md#scripts) exit with code `0` on success. Review [custom plugin compatibility](release-notes/2.8.0.md#custom-plugins). If paired, read the [Collector upgrade and rollback steps](collector.md#upgrade-a-paired-host) before the first report.

Review validation and notification settings before switching over. Confirm the FTPS certificate or SFTP host key with the server administrator. Check the HTTPS endpoints used by the CA and provider plugins, and verify that authenticated email delivery uses TLS.

FTPS uses .NET TLS. FastACME 2.8.0 and later omit the GnuTLS libraries and separate archive. Leave the old DLLs behind when moving to a clean directory. Remove `Validation.Http.Ftp.UseGnuTls` or its older spelling `Validation.Ftp.UseGnuTls` from your settings. If either is enabled, the FTP plugin logs a warning and continues with .NET TLS.

1. **Record the current setup.** Note the executable path, scheduled identity, active settings, CA, plugin versions, certificate bindings and scheduled jobs. For a move from simple-acme, also check [data paths and migration](../DNS-01.md#moving-an-existing-renewal).
2. **Prepare a matching build.** [Verify](release-checks.md#verify-a-download) the client and its plugins and extract them together in a clean directory. On Linux, check the [native dependencies](#linux-prerequisites). Review [script parameters](troubleshooting.md#scripts) and any unattended account registration. When the CA publishes terms, use `--accepttos` only after reviewing and accepting them.
3. **Test separately.** Exercise a [staging order](#prepare-a-staging-order) and [due renewal](renewals.md#exercise-the-scheduled-path-in-staging) under the intended identity. Check the certificate, plugin cleanup, script arguments and service reloads. A new executable directory alone does not isolate the active settings.
4. **Pause and back up.** Pause scheduled jobs and wait for active renewals to finish. If paired, follow [upgrade a paired host](collector.md#upgrade-a-paired-host) before replacing files. Keep protected copies of the old binaries, settings, account keys, renewals, cache, provider registrations, scripts and job definitions.
5. **Switch over and verify.** Install the new files, preserve your active settings and check the production CA and renewal list. Restore the previous reporting mode and resume the scheduled jobs with the new executable. A single job can check multiple renewals. Confirm that no old job still handles the same renewals. Verify the certificate served after renewal. If a check fails, [roll back](renewals.md#switch-over-or-roll-back) with the matching binaries, configuration and bindings.

### Move away from Huawei Cloud DNS

Releases after 2.9.1 do not include the Huawei Cloud plugin. Complete these steps on 2.9.1 before upgrading a host that uses it.

1. Choose another validation method. If the zone stays with Huawei Cloud, delegate the challenge name to acme-dns or another supported provider, or use a DNS script.
2. Change each affected renewal and each matching global validation setting. Test one renewal in [staging](#prepare-a-staging-order).
3. Delete the Huawei Cloud plugin libraries. `wacs --update` stops without changing anything while the plugin is installed.

After an upgrade, FastACME skips any renewal that still uses the plugin, logs an error and leaves its file unchanged. A global validation setting that uses the plugin no longer applies, and FastACME cannot save changes to the global settings. To recover, restore the matching 2.9.1 client and plugin, then complete the steps above.
