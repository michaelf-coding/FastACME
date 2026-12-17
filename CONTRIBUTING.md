# Contributing to FastACME

<!-- Modified by the FastACME project from simple-acme. -->

Start with [the build instructions](docs/getting-started.md). Create a branch from `main`. Keep changes focused and include a test that fails before a bug fix. Use synthetic domains and credentials.

From the repository root, run the focused DNS tests in PowerShell.

```powershell
dotnet test src/main.test/wacs.test.csproj --filter "FullyQualifiedName~ValidationPluginTests&FullyQualifiedName!~DnsScriptTests"
```

For endpoint changes, use `--filter "FullyQualifiedName~AcmeEndpointTests"`. External script suites and public DNS lookups have separate environment requirements. State exactly which tests you ran. For provider changes, cover concurrent values, failed acknowledgments and cleanup.

Use [FastACME issues](https://github.com/michaelf-coding/FastACME/issues/new/choose) for non-sensitive defects. Never include live credentials, private records or raw configuration in a report. Follow [SECURITY.md](SECURITY.md) for confidential matters.
