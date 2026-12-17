# First run on Windows

[FastACME](../README.md) / Getting started

Use a separate directory and a non-production test name. You can explore the menus without providing an account key, a DNS token or a real domain.

## Build the client

Install Git and the .NET 10 SDK. In PowerShell, run the following commands.

```powershell
git -c core.longpaths=true clone --recurse-submodules https://github.com/michaelf-coding/FastACME.git
Set-Location FastACME
git submodule status
dotnet build src/main/wacs.csproj -c Release -r win-x64
Set-Location src/main/bin/Release/net10.0/win-x64
```

Use a short checkout path on Windows. The clone command enables long paths for this invocation because the parser submodule contains deeply nested tests. A leading minus on a submodule entry means the source is missing. Run `git -c core.longpaths=true submodule update --init --recursive` in the repository root and build again. Keep the build output together. The executable loads adjacent libraries and resources. Back up any edited settings before rebuilding.

## Inspect the menu

**Check existing settings first.** The Windows x64 build above can reuse `%ProgramData%\FastACME\settings.json` across build directories. On first run it can copy the template from the build output to that location. If the file already exists, changing the template may have no effect. Check `Client.ConfigurationPath`, `Client.LogPath` and `Acme.DefaultBaseUriTest` in the active configuration. Use a separate test machine or VM if an existing installation manages live certificates.

```powershell
.\wacs.exe --test --notaskscheduler
```

Confirm the startup address points to the expected staging CA. The supplied test settings use the Let's Encrypt staging directory. An explicit `--baseuri` overrides this choice, even with `--test`. The client checks connectivity at startup. The scheduler flag suppresses automatic task setup. Test mode still permits real DNS changes and local installation.

Choose **M** at the main menu to select how FastACME gets the names for a certificate.

![Source menu in test mode with IIS unavailable, manual entry selected, an existing CSR option and an abort command](screenshots/certificate-source.png)

| Source | When to use it |
| --- | --- |
| IIS bindings | IIS defines the hostnames and the account has access to those bindings. Check the selected sites before proceeding. |
| Manual | You want an explicit set of names independent of a web server. |
| Existing CSR | Another system created the request and controls its private key. Keep the key on that system. |

To leave without starting an order, press **C** here and **Q** at the main menu. Use `.\wacs.exe --test --help --closeonfinish` for the options available in this build.

## Prepare a staging order

1. Choose a name in a zone you control. Use a test zone where possible. Wildcard names require DNS validation.
2. Check that the intended validation plugin is present. External providers require a compatible plugin build. See the [provider table](../DNS-01.md#provider-requirements).
3. Review the validation method, certificate store and installation steps. For a first test use isolated storage and avoid live service bindings.
4. If you continue, inspect the validation result, confirm the expected certificate names and check cleanup. Staging certificates are for testing. Keep them out of production trust stores.

Continue with [renewals](renewals.md) or [diagnose startup errors](troubleshooting.md).
