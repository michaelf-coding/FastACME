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

The [documentation site](website/README.md) is built from the Markdown files of this repository and of FastACME-Collector. Write documentation in those files, link to other documents with relative links and add a new document to `website/pages.toml`. The `Documentation site` workflow builds the site for every pull request and stops on a broken link.

The reference pages of the site are written from `website/reference`, which holds the descriptions that the client gives of its options, plugins and settings. A change to one of them needs an [update of those files](website/README.md#update-the-reference). The `Reference data` workflow compares them with the client on Windows. When they are out of date, it fails and keeps the current files as an artifact.

## Releases

1. Set `<Version>` in `src/main/wacs.csproj` to the new version, for example `2.5.1`. Keep `AssemblyVersion` and `FileVersion` on the matching four-part number.
2. Add release notes at `docs/release-notes/<version>.md` and the [update policy](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/update-manifest.md#publish-a-release) at `docs/release-notes/<version>.json`. Update the version references in the README and `docs/release-checks.md`. Confirm each new stable release line in `SECURITY.md` and retain the other supported lines until their support changes.
3. Merge the change to `main` and wait for the unit tests to pass.
4. Push the tag `v<version>` on that commit. The [release workflow](.github/workflows/release.yml) runs the tests, builds every archive and verifies the checksums.
5. Approve the waiting deployment to the `release` environment in the workflow run. The workflow then writes `update-manifest.json`, attests every release file and creates a draft GitHub release with the notes file. A version with a suffix such as `-rc.1` has no manifest and is published as a prerelease at once.
6. Sign `update-manifest.json` with the release key, add `update-manifest.json.sig` to the draft and publish it as the latest release. The release key is not stored on GitHub.

The workflow stops if the tag does not match the project version, or the notes or policy file is missing. If a release run fails before publishing, rerun the original tag job or use `gh workflow run release.yml --ref v2.9.1 -f tag=v2.9.1` with the intended tag in both places. A branch run cannot publish a tag. The workflow does not replace the files of an existing release or draft. Delete the draft before building the same tag again.
