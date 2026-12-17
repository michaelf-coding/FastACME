# FastACME

<!-- Modified by the FastACME project from simple-acme. -->

FastACME is a cross-platform ACME client for issuing and renewing TLS certificates. It is an independent fork of [simple-acme](https://github.com/simple-acme/simple-acme), which descends from [win-acme](https://github.com/win-acme/win-acme). The command remains `wacs` for compatibility.

**Development build.** Start with a staging CA and a disposable DNS zone. The provider tests use simulated responses. No production issuance, live provider writes or unattended renewals have been certified for this build.

## Build from source

Install a .NET SDK that supports .NET 10 and the .NET 10 runtime. From the repository root on Windows, run these commands.

```powershell
dotnet build src/main/wacs.csproj -c Release -r win-x64
dotnet test src/main.test/wacs.test.csproj --filter "FullyQualifiedName~ValidationPluginTests&FullyQualifiedName!~DnsScriptTests"
```

The Windows CLI is in `src/main/bin/Release/net10.0/win-x64/`. For Linux x64, use `-r linux-x64`. External DNS plugins have separate projects. Build a matching version of each plugin you use. The targeted test command covers mocked DNS workflows and excludes script fixtures.

## What changed

- DNS-01 verification checks whole zone labels, follows at most 16 CNAME links and stops on cycles. Parallel challenges share one client. Failed pre-validation stops submission by default.
- acme-dns requires HTTPS, checks provider acknowledgments and protects saved registrations according to the configured storage policy.
- Route 53 and Google Cloud DNS preserve other TXT values and existing TTLs. GoDaddy can clean up individual records with the v3 API. Legacy GoDaddy credentials require manual cleanup.
- Diagnostic HTTP logs omit URL paths, queries and bodies. The command line masks declared secret options. The optional release check points to FastACME and is off by default.

Read the [DNS operations and upgrade notes](DNS-01.md) before switching a renewal. In particular, a fresh FastACME installation has a different default data directory. Keep existing scheduled tasks under review to avoid running two renewal jobs for the same certificate.

## Project and support

Use [FastACME issues](https://github.com/michaelf-coding/FastACME/issues) for reproducible defects in this fork. Read the [security policy](SECURITY.md) before sending logs or reporting sensitive issues. The [upstream manual](https://simple-acme.com/manual/getting-started) describes inherited commands. Fork-specific changes are documented here.

## Attribution and license

Based on [simple-acme at 762a6913](https://github.com/simple-acme/simple-acme/commit/762a69130413c36bc42477e3d85b9979c726b7d8). Credit to Wouter Tinus and [all upstream contributors](https://github.com/simple-acme/simple-acme/graphs/contributors). The upstream project accepts [sponsorship](https://github.com/sponsors/WouterTinus).

FastACME contributors modified the DNS providers, validation flow, credential handling, diagnostics, tests, project metadata and documentation. Source is licensed under the [Apache License 2.0](LICENSE). Third-party components retain their respective licenses.
