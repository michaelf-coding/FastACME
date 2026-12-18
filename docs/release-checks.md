# FastACME 2.6.1 verification

[FastACME](../README.md) / Release verification

FastACME builds self-contained archives for Windows and Linux. The examples use version 2.6.1. Choose a published version from [GitHub Releases](https://github.com/michaelf-coding/FastACME/releases) and use its tag and filenames throughout. The command remains `wacs`. The executable's numeric file version for this example is 2.6.1.0.

## Downloads

Each client archive contains a self-contained executable, `settings_default.json`, `Web_Config.xml`, the public suffix list, a `Scripts` folder and `version.txt`, which names the platform, configuration and commit.

| Archive | Contents |
| --- | --- |
| `FastACME.v2.6.1.<platform>.pluggable.zip` | Client that loads plugin libraries placed next to the executable. Use this build for Route 53, Google Cloud DNS, GoDaddy and the other external providers. |
| `FastACME.v2.6.1.<platform>.trimmed.zip` | Smaller client limited to the built-in plugins. It cannot load external plugins. |
| `plugin.<type>.<name>.v2.6.1.zip` | External plugin. Extract the libraries next to a pluggable client of the same version. |
| `gnutls.v2.6.1.x64.zip` | Native GnuTLS libraries for FTPS with the FTP validation plugin on 64-bit Windows. |
| `FastACME.2.6.1.nupkg` | The client as a .NET tool package. |
| `SHA256SUMS.txt` | SHA-256 checksums of every other file in the release. |

`<platform>` is one of `win-x64`, `win-x86`, `win-arm64`, `linux-x64` and `linux-arm64`.

## Verify a download

Save the archives and `SHA256SUMS.txt` from the same release in a new directory. Version 2.6.0 provides checksums only. For 2.6.1 and newer, verify each downloaded asset, including the checksum file, using GitHub CLI. These examples require both attestations to match the selected tag.

```sh
gh attestation verify SHA256SUMS.txt -R michaelf-coding/FastACME --source-ref refs/tags/v2.6.1
gh attestation verify FastACME.v2.6.1.linux-x64.pluggable.zip -R michaelf-coding/FastACME --source-ref refs/tags/v2.6.1
```

On Windows, substitute your chosen Windows filename in the second command. Repeat it for any plugin archives. Stop if any verification fails.

The archives are not code-signed. Compare each download with `SHA256SUMS.txt` before extracting it.

On Linux, run the check from the download directory. `--ignore-missing` skips the files you did not download.

```bash
sha256sum --check --strict --ignore-missing SHA256SUMS.txt
```

On Windows, compare the output of this command with the line for the same file in `SHA256SUMS.txt`.

```powershell
(Get-FileHash .\FastACME.v2.6.1.win-x64.pluggable.zip -Algorithm SHA256).Hash.ToLowerInvariant()
```

The [release workflow](../.github/workflows/release.yml) builds the archives on GitHub-hosted runners from the tagged commit and verifies the checksums before publishing.

## Reproduce the build

Use a short directory on Windows with Git and the .NET SDK version specified in `global.json` (10.0.404 for this release). Clone the tag with its pinned submodules. An automatically generated source archive can omit submodule contents.

Run `./build/02-build.ps1 -RestoreOnly` to check the release dependency locks without publishing. When deliberately changing dependencies or the SDK, run `./build/02-build.ps1 -UpdateLockFiles` and review the generated files in `build/locks/` before committing.

```powershell
git -c core.longpaths=true clone --branch v2.6.1 --recurse-submodules https://github.com/michaelf-coding/FastACME.git
Set-Location FastACME
git rev-parse HEAD
git -c core.longpaths=true submodule status
dotnet build src/main/wacs.csproj -c Release -r win-x64
dotnet test src/main.test/wacs.test.csproj --filter "FullyQualifiedName!~InstallationPluginTests&FullyQualifiedName!~CsrScriptArgumentTests&FullyQualifiedName!~DnsScriptTests&FullyQualifiedName!~When_resolving_name_servers"
```

Record the resolved commit and the submodule revisions. The filter excludes script suites and public DNS fixtures. Run public lookups separately with `--filter "FullyQualifiedName~When_resolving_name_servers"`. Review any failures against the current public DNS answers. Run script integration tests only in an isolated environment where those fixtures can execute safely.

To produce the release archives, run the build script with PowerShell 7 from the repository root. It writes the archives and `SHA256SUMS.txt` to `out/release`.

```powershell
pwsh ./build/build.ps1
```

Pass `-Platforms` and `-Configs` to build a subset, for example `-Platforms win-x64 -Configs Release`. `-SkipPlugins` and `-SkipNuGet` leave out the plugin archives and the tool package. The executables are not bit-for-bit reproducible, so compare behavior and the reported version rather than checksums.

## Acceptance checks

Run these checks in your own environment before production use. Use synthetic identities, a dedicated test configuration, a disposable zone and a staging CA. Track each result as passed, failed or untested. Record the platform, provider version, expected result, actual result and sanitized evidence.

| Area | Check | Expected outcome |
| --- | --- | --- |
| Endpoint selection | Remove the test endpoint in an isolated configuration and run with `--test` without an override. | Nonzero exit before contact with the production CA. Restore the test endpoint before continuing. |
| Registration | Exercise a legacy acme-dns registration under the intended service identity with protection enabled. Repeat after restart. | The registration remains usable. Credentials do not appear in client logs or the saved server URI. Access controls survive rewriting. |
| Failure reporting | Simulate rejected writes, redirects, incomplete replies and a failed cleanup. | No false success. A rejected or unconfirmed write does not authorize deleting unrelated data. |
| Shared TXT values | Start with a sentinel value and a known TTL. Test a wildcard and a base name concurrently. Add a separate value between creation and cleanup. | All independent values and the TTL survive. Only owned values are removed. Check the [provider-specific exceptions](../DNS-01.md#provider-requirements). |
| Resolver | Exercise a valid alias, a cycle, a delegated subdomain, split TXT strings and an unavailable authoritative server. | Resolution terminates predictably and matches complete record values. Missing evidence stops submission by default. |
| Lifecycle | Complete a test order, check the installed certificate and run a due renewal under the scheduled identity. | The intended binding serves the replacement certificate, temporary records are accounted for and exactly one scheduled job owns the renewal. |
| Reporting | Pair a test client with a disposable collector key and an empty `--data` directory, then run `once`. Repeat in machine mode with test renewals. | `OK` on each send. The collector lists the client and its snapshot matches the test renewals. No private key, password or DNS credential appears in the report or `reporter.log`. |
| Remote renewal | On a test machine, pin a management key and allow `renew`. Queue a renewal for a test renewal, a second renewal of the same ID within 10 minutes, a forced renewal twice within 24 hours and a command after turning management off. On Windows, confirm that a renewal with IIS and certificate store installation succeeds through the reporter service. | The first renewal runs once through the scheduled path. The second renewal within 10 minutes and the second forced renewal are rejected with `rate-limited`. No command runs while management is off. The reporter service renewal installs the certificate. |

## Limits

Provider simulations cannot verify account permissions, real propagation or service reloads. An uncertain provider response may require manual reconciliation. GoDaddy legacy cleanup is manual when other TXT values share the challenge name. Windows event log registration may require administrator access. Validate the [rollback steps](renewals.md#switch-over-or-roll-back) before replacing an existing client. Keep production keys, raw logs and customer identifiers out of reports.
