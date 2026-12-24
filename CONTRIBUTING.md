# Contributing to FastACME

<!-- Modified by the FastACME project from simple-acme. -->

Start with [the build instructions](docs/getting-started.md). Create a branch from `main`. Keep changes focused and include a test that fails before a bug fix. Use synthetic domains and credentials.

From the repository root, run the focused DNS tests in PowerShell.

```powershell
dotnet test src/main.test/wacs.test.csproj --filter "FullyQualifiedName~ValidationPluginTests&FullyQualifiedName!~DnsScriptTests"
```

For endpoint changes, use `--filter "FullyQualifiedName~AcmeEndpointTests"`. External script suites and [opt-in public DNS lookups](docs/release-checks.md) have separate environment requirements. State exactly which tests you ran. For provider changes, cover concurrent values, failed acknowledgments and cleanup.

The Group Policy templates in `dist/PolicyDefinitions` are generated from the settings classes. After you add or change a setting, run the test `TemplatesMatchSettings` with the environment variable `FASTACME_UPDATE_TEMPLATES` set to `1` and commit the updated files.

Use [FastACME issues](https://github.com/michaelf-coding/FastACME/issues/new/choose) for non-sensitive defects. Never include live credentials, private records or raw configuration in a report. Follow [SECURITY.md](SECURITY.md) for confidential matters.

## Documentation

The [documentation site](website/README.md) is built from the Markdown files of this repository and of FastACME-Collector. Write documentation in those files, link to other documents with relative links and add a new document to `website/pages.toml`. The `Documentation site` workflow builds the site for every pull request and stops on a broken link. For `main` it also [publishes the site](website/README.md#github-pages).

The reference pages of the site are written from `website/reference`, which holds the descriptions that the client gives of its options, plugins and settings. A change to one of them needs an [update of those files](website/README.md#update-the-reference). The `Reference data` workflow compares them with the client on Windows. When they are out of date, it fails and keeps the current files as an artifact.

## Releases

1. Set `<Version>` in `src/main/wacs.csproj` to the new version, for example `2.5.1`. Keep `AssemblyVersion` and `FileVersion` on the matching four-part number.
2. Add release notes at `docs/release-notes/<version>.md` and the [update policy](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/update-manifest.md#publish-a-release) at `docs/release-notes/<version>.json`. Update the version references in the README and `docs/release-checks.md`. Confirm each new stable release line in `SECURITY.md` and retain the other supported lines until their support changes.
3. Merge the change to `main` and wait for the unit tests to pass.
4. Push the tag `v<version>` on that commit. The [release workflow](.github/workflows/release.yml) runs the tests, builds every archive and the Windows installers, [signs the Windows files](#code-signing) if an account is configured, tests the installer and verifies the checksums.
5. Approve the waiting deployment to the `release` environment in the workflow run. The workflow then writes `update-manifest.json`, attests every release file and creates a draft GitHub release with the notes file. A version with a suffix such as `-rc.1` has no manifest and is published as a prerelease at once.
6. Sign `update-manifest.json` with the release key, add `update-manifest.json.sig` to the draft and publish it as the latest release. The release key is not stored on GitHub.
7. Optionally run the [Packages workflow](.github/workflows/packages.yml) with the tag. It verifies the release and prepares the WinGet manifests and the Chocolatey package. Select the options to publish to nuget.org and Chocolatey. Submit the WinGet manifests as a pull request to [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs).

The workflow stops if the tag does not match the project version, or the notes or policy file is missing. If a release run fails before publishing, rerun the original tag job or use `gh workflow run release.yml --ref v2.9.1 -f tag=v2.9.1` with the intended tag in both places. A branch run cannot publish a tag. The workflow does not replace the files of an existing release or draft. Delete the draft before building the same tag again.

### Code signing

The `package` job of the release workflow signs `wacs.exe`, the FastACME plugin libraries, the installers and their uninstaller with [Azure Artifact Signing](https://learn.microsoft.com/en-us/azure/artifact-signing/overview). Third-party libraries are not signed again. The job uses the `signing` environment. Without the variables below, it publishes unsigned files and adds a warning to the run.

1. Create the Artifact Signing account, complete the identity validation and create a public trust certificate profile.
2. Create a Microsoft Entra application without a secret. Give it the **Artifact Signing Certificate Profile Signer** role on the certificate profile only.
3. In the repository settings, create the `signing` environment and limit its deployments to tags that match `v*`. Do this before the next step, because every job in this environment can request signatures.
4. Add a federated credential for GitHub Actions to the application, for this repository and the environment `signing`.
5. Add these variables to the environment: `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `SIGNING_ENDPOINT`, `SIGNING_ACCOUNT` and `SIGNING_PROFILE`. None of them is a secret.

The job stops if a signature is missing, invalid or without a timestamp. The pull request checks run the same steps with a temporary certificate.

### Package registries

The publishing jobs of the Packages workflow use the `packages` environment. Limit it to the `main` branch and require approval.

- **nuget.org.** Add a [trusted publishing](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing) policy for this repository, the workflow `packages.yml` and the environment `packages`. Set the variable `NUGET_USER` to the nuget.org profile name.
- **Chocolatey.** Add the secret `CHOCOLATEY_API_KEY`. New versions are published after moderation.
