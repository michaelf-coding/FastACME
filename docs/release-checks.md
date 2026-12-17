# FastACME 2.5.0-rc.1 verification

[FastACME](../README.md) / Release candidate

This is a source release for staging evaluation. It includes changes to provider writes, cleanup, credential storage, resolver behavior and endpoint selection. The command remains `wacs`. The executable's numeric file version is 2.5.0.0. Its informational version identifies the release candidate.

## Reproduce the build

Use a short directory on Windows with Git and a .NET SDK that supports .NET 10. Clone the tag with its pinned submodules. An automatically generated source archive can omit submodule contents.

```powershell
git -c core.longpaths=true clone --branch v2.5.0-rc.1 --recurse-submodules https://github.com/michaelf-coding/FastACME.git
Set-Location FastACME
git rev-parse HEAD
git -c core.longpaths=true submodule status
dotnet build src/main/wacs.csproj -c Release -r win-x64
dotnet test src/main.test/wacs.test.csproj --filter "FullyQualifiedName!~InstallationPluginTests&FullyQualifiedName!~CsrScriptArgumentTests&FullyQualifiedName!~DnsScriptTests&FullyQualifiedName!~When_resolving_name_servers"
```

Record the resolved commit and the submodule revisions. The filter excludes script suites and public DNS fixtures. Run public lookups separately with `--filter "FullyQualifiedName~When_resolving_name_servers"`. Review any failures against the current public DNS answers. Run script integration tests only in an isolated environment where those fixtures can execute safely.

## Acceptance checks

Use synthetic identities, a dedicated test configuration, a disposable zone and a staging CA. Track each result as passed, failed or untested. Record the platform, provider version, expected result, actual result and sanitized evidence.

| Area | Check | Expected outcome |
| --- | --- | --- |
| Endpoint selection | Remove the test endpoint in an isolated configuration and run with `--test` without an override. | Nonzero exit before contact with the production CA. Restore the test endpoint before continuing. |
| Registration | Exercise a legacy acme-dns registration under the intended service identity with protection enabled. Repeat after restart. | The registration remains usable. Credentials do not appear in client logs or the saved server URI. Access controls survive rewriting. |
| Failure reporting | Simulate rejected writes, redirects, incomplete replies and a failed cleanup. | No false success. A rejected or unconfirmed write does not authorize deleting unrelated data. |
| Shared TXT values | Start with a sentinel value and a known TTL. Test a wildcard and a base name concurrently. Add a separate value between creation and cleanup. | All independent values and the TTL survive. Only owned values are removed. Check the [provider-specific exceptions](../DNS-01.md#provider-requirements). |
| Resolver | Exercise a valid alias, a cycle, a delegated subdomain, split TXT strings and an unavailable authoritative server. | Resolution terminates predictably and matches complete record values. Missing evidence stops submission by default. |
| Lifecycle | Complete a test order, check the installed certificate and run a due renewal under the scheduled identity. | The intended binding serves the replacement certificate, temporary records are accounted for and exactly one scheduled job owns the renewal. |

## Limits before production use

Provider simulations cannot verify account permissions, real propagation or service reloads. An uncertain provider response may require manual reconciliation. GoDaddy legacy cleanup is manual when other TXT values share the challenge name. Windows event log registration may require administrator access. Validate the [rollback steps](renewals.md#switch-over-or-roll-back) before replacing an existing client. Keep production keys, raw logs and customer identifiers out of reports.
