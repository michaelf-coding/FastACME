# First run on Windows

[FastACME](../README.md) / Getting started

Use a separate directory and a non-production test name. You can explore the menus without providing an account key, a DNS token or a real domain.

## Build the client

To use a prebuilt client instead, download and verify a `pluggable` archive as described in [downloads](release-checks.md#downloads), extract it to a new directory and continue with [Inspect the menu](#inspect-the-menu).

Install Git and the .NET 10 SDK. In PowerShell, run the following commands.

```powershell
git -c core.longpaths=true clone --recurse-submodules https://github.com/michaelf-coding/FastACME.git
Set-Location FastACME
git submodule status
dotnet build src/main/wacs.csproj -c Release -r win-x64
Set-Location src/main/bin/Release/net10.0/win-x64
```

Use a short checkout path on Windows. The clone command enables long paths for this invocation because the parser submodule contains deeply nested tests. A leading minus on a submodule entry means the source is missing. Run `git -c core.longpaths=true submodule update --init --recursive` in the repository root and build again. Keep the build output together. The executable loads adjacent libraries and resources. Back up any edited settings before rebuilding.

### Build on Linux

The same sources build a Linux client. Install Git and the .NET 10 SDK, then run the following commands in a shell. Use `linux-arm64` on 64-bit ARM.

```bash
git clone --recurse-submodules https://github.com/michaelf-coding/FastACME.git
cd FastACME
dotnet build src/main/wacs.csproj -c Release -r linux-x64
cd src/main/bin/Release/net10.0/linux-x64
./wacs --test --notaskscheduler
```

The rest of this guide uses Windows paths and PowerShell. On Linux the executable is `./wacs`, the default settings are stored under `/usr/share/FastACME` for a privileged user, and a cron job takes the place of the scheduled task.

## Inspect the menu

**Check existing settings first.** The Windows x64 build above can reuse `%ProgramData%\FastACME\settings.json` across build directories. On first run it can copy the template from the build output to that location. If the file already exists, changing the template may have no effect. Check `Client.ConfigurationPath`, `Client.LogPath` and `Acme.DefaultBaseUriTest` in the active configuration. Use a separate test machine or VM if an existing installation manages live certificates.

```powershell
.\wacs.exe --test --notaskscheduler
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

The default build includes acme-dns and script validation. Other DNS providers, including Amazon Route 53, Google Cloud DNS and GoDaddy, are separate projects under `src/plugin.validation.dns.*`. The client loads every plugin library it finds next to the executable.

From the repository root, publish the plugin and copy the files that the build output does not already contain. This example adds Route 53.

```powershell
dotnet publish src/plugin.validation.dns.route53/wacs.validation.dns.route53.csproj -c Release -o src/plugin.validation.dns.route53/bin/publish
robocopy src\plugin.validation.dns.route53\bin\publish src\main\bin\Release\net10.0\win-x64 /E /XC /XN /XO
```

The `robocopy` switches skip files that already exist, so the client's own libraries are left untouched. An exit code below 8 means the copy succeeded. Use `wacs.validation.dns.googledns.csproj` or `wacs.validation.dns.godaddy.csproj` in the matching project directory for the other providers.

With a downloaded pluggable client, extract `plugin.validation.dns.route53.v2.5.0.zip` into the client directory instead. Plugin archives contain only the libraries that the client does not already include.

Start the client again and choose **M**. After you select a source, the provider appears in the validation list.

![Validation method list with HTTP, DNS, TLS-ALPN and script options, including GoDaddy, Google Cloud DNS, Route 53 and acme-dns](screenshots/validation-methods.png)

Build plugins from the same commit as the client. Review the [provider requirements](../DNS-01.md#provider-requirements) before the first order.

## Prepare a staging order

1. Choose a name in a zone you control. Use a test zone where possible. Wildcard names require DNS validation.
2. Check that the intended validation plugin is present. External providers require a compatible plugin build. See the [provider table](../DNS-01.md#provider-requirements).
3. Review the validation method, certificate store and installation steps. For a first test use isolated storage and avoid live service bindings.
4. If you continue, inspect the validation result, confirm the expected certificate names and check cleanup. Staging certificates are for testing. Keep them out of production trust stores.

Continue with [renewals](renewals.md) or [diagnose startup errors](troubleshooting.md).
