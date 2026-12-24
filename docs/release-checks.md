# FastACME 2.10.0-rc.1 verification

[FastACME](../README.md) / Release verification

These examples target the release candidate FastACME 2.10.0-rc.1. For another version, use the guide in its release tag. The executable is `wacs`. Its file version is `2.10.0.0`, and `wacs --version` shows `2.10.0-rc.1`. Follow the [upgrade checklist](getting-started.md#upgrade-an-existing-installation) before replacing an existing client.

## Downloads

Each client archive contains a self-contained executable with .NET 10.0.16, `settings_default.json`, `Web_Config.xml`, the public suffix list, a `Scripts/README.txt` link to example scripts and `version.txt`, which names the platform, configuration and commit.

| Archive | Contents |
| --- | --- |
| `FastACME.v2.10.0-rc.1.<platform>.pluggable.zip` | Client that loads plugin libraries placed next to the executable. Use this build for Route 53, Google Cloud DNS, GoDaddy and the other external providers. |
| `FastACME.v2.10.0-rc.1.<platform>.trimmed.zip` | Smaller client limited to the built-in plugins. It cannot load external plugins. |
| `FastACME.v2.10.0-rc.1.win-<x64 or arm64>-setup.exe` | [Windows installer](getting-started.md#use-the-windows-installer) for the pluggable client and its plugins. |
| `plugin.<type>.<name>.v2.10.0-rc.1.zip` | External plugin. Extract the libraries next to a pluggable client of the same version. |
| `FastACME.2.10.0-rc.1.nupkg` | The client as a .NET tool package. |
| `SHA256SUMS.txt` | SHA-256 checksums of the archives and the tool package. |
| `update-manifest.json`, `update-manifest.json.sig` | The [signed update manifest](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/update-manifest.md). Stable releases only. |

`<platform>` is one of `win-x64`, `win-x86`, `win-arm64`, `linux-x64` and `linux-arm64`. Check the [Linux prerequisites](getting-started.md#linux-prerequisites) on minimal systems.

## Verify a download

Download the client, any required plugins and `SHA256SUMS.txt` from the same release into a new directory. The archives and installers are not code signed. For 2.10.0-rc.1, verify the build attestation of **each file** with [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify), then check the archive digests against the verified list. Stop before extraction if any check fails.

**Linux x64**

```sh
gh attestation verify SHA256SUMS.txt -R michaelf-coding/FastACME --source-ref refs/tags/v2.10.0-rc.1 &&
  gh attestation verify FastACME.v2.10.0-rc.1.linux-x64.pluggable.zip -R michaelf-coding/FastACME --source-ref refs/tags/v2.10.0-rc.1 &&
  sha256sum --check --strict --ignore-missing SHA256SUMS.txt
```

Use the exact name of the ZIP you chose. Repeat the archive attestation check for each plugin. Confirm `OK` for every downloaded archive. The checksum command skips missing files.

**Windows x64**

Adjust the filename in `$archives` for your build and add each plugin ZIP to the list.

```powershell
$archives = @('FastACME.v2.10.0-rc.1.win-x64.pluggable.zip')
foreach ($file in @('SHA256SUMS.txt') + $archives) {
    gh attestation verify $file -R michaelf-coding/FastACME --source-ref refs/tags/v2.10.0-rc.1
    if (-not $? -or $LASTEXITCODE -ne 0) { throw "Attestation failed for $file" }
}
$checksums = Get-Content -LiteralPath 'SHA256SUMS.txt' -ErrorAction Stop
foreach ($archive in $archives) {
    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    if ($checksums -cnotcontains "$hash  $archive") { throw "Checksum failed for $archive" }
    Write-Output "$archive OK"
}
```

**Earlier releases.** FastACME 2.6.0 provides checksums only. Compare each archive's SHA-256 digest with the exact filename in that release's `SHA256SUMS.txt`.

New builds include `LICENSE` and `ATTRIBUTION.md` in each client ZIP, plugin ZIP and tool package. These notices were absent from the 2.9.0 ZIPs. Plugin DLLs with a shared filename must match byte for byte. Run `python .github/release-checks/verify_archives.py out/release` to compare notices and distributed client files with this checkout.

The [release workflow](../.github/workflows/release.yml) builds the archives on GitHub-hosted runners from the tagged commit and verifies the checksums before publishing.

## Reproduce the build

Use a short directory on Windows with Git and the .NET SDK version specified in `global.json` (10.0.405 for this release). After the tag is published, clone it with its pinned submodules. An automatically generated source archive can omit submodule contents.

```powershell
git -c core.longpaths=true clone --branch v2.10.0-rc.1 --recurse-submodules https://github.com/michaelf-coding/FastACME.git
Set-Location FastACME
git rev-parse HEAD
git -c core.longpaths=true submodule status
dotnet build src/main/wacs.csproj -c Release -r win-x64
dotnet test src/main.test/wacs.test.csproj --filter "FullyQualifiedName!~InstallationPluginTests&FullyQualifiedName!~CsrScriptArgumentTests&FullyQualifiedName!~DnsScriptTests&TestCategory!=LiveDns"
```

Record the resolved commit and the submodule revisions. Run `./build/02-build.ps1 -RestoreOnly` to check the release dependency locks without publishing. The filter excludes script suites and public DNS fixtures. The normal test and release jobs use resolver fixtures for CNAME, TXT and name server checks. To run the additional public lookups, choose **Run workflow** in **Unit tests** and enable **Run additional public DNS lookups**, or set `FASTACME_LIVE_DNS=1` for a local test run with `--filter "TestCategory=LiveDns"`. Review any failures against the current public DNS answers. Run script integration tests only in an isolated environment where those fixtures can execute safely.

To produce the release archives, run the build script with PowerShell 7 from the repository root. It writes the archives and `SHA256SUMS.txt` to `out/release`.

```powershell
pwsh ./build/build.ps1
```

Pass `-Platforms` and `-Configs` to build a subset, for example `-Platforms win-x64 -Configs Release`. `-SkipPlugins` and `-SkipNuGet` leave out the plugin archives and the tool package. The Windows installers need Windows and [Inno Setup 6](https://jrsoftware.org/isdl.php). Pass `-SkipInstaller` to leave them out. The executables are not bit-for-bit reproducible, so compare behavior and the reported version rather than checksums.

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
| Reporting key rotation | [Rotate the key](collector.md#collector-key-changes) on a test collector and send two reports. | The host learns the new key, then uses it. The collector's `status` clears the client's `previous reporting key` marker before retirement. |
| Installation scripts | Test the [configured parameters](troubleshooting.md#scripts) under the intended renewal identity. Repeat with a nonzero script exit followed by a successful installation step. | The second run reports failure and skips removal of the previous certificate. Verify every file and binding separately. |
| Remote renewal | On a paired test machine, allow `renew` and queue a due renewal. Request the same ID again within 10 minutes. Test forced renewal separately with two requests more than 10 minutes apart within 24 hours. | The due renewal runs once. The repeated request and second forced attempt return `rate-limited`. Verify the installed certificate independently. |
| Windows reporter | Test a managed renewal using IIS and certificate store installation through the Windows service. | The new certificate reaches the intended store and binding. |
| Linux reporter | With the reporter service installed, enable `renew`, check `status`, exercise a renewal, then turn management off. | The [action path](collector.md#the-reporter-service-with-management-on) is active while renewals are allowed. A request starts the separate action service. Turning management off removes the action units and keeps reporting available. |

## Limits

Provider simulations cannot verify account permissions, real propagation or service reloads. An uncertain provider response may require manual reconciliation. GoDaddy legacy cleanup is manual when other TXT values share the challenge name. Windows event log registration may require administrator access. Validate the [rollback steps](renewals.md#switch-over-or-roll-back) before replacing an existing client. Keep production keys, raw logs and customer identifiers out of reports.
