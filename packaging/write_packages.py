#!/usr/bin/env python3
"""Write the WinGet manifests and the Chocolatey package source for one release.

Usage: write_packages.py VERSION RELEASE_FOLDER OUTPUT [INSTALLER_URL]

RELEASE_FOLDER holds SHA256SUMS.txt of the release. OUTPUT receives the folders winget and
chocolatey. INSTALLER_URL replaces the folder address of the release on GitHub for tests.
"""
import re
import sys
from pathlib import Path

RELEASES = "https://github.com/michaelf-coding/FastACME/releases"
IDENTIFIER = "FastACME.FastACME"
PRODUCT = "{E4D2B6C8-93A1-4F57-8C0E-2B7A61F5D309}_is1"  # AppId in build/installer/fastacme.iss
SCHEMA = "1.10.0"
ARCHITECTURES = ("x64", "arm64")


def checksums(folder):
    lines = (Path(folder) / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines()
    return {name: digest for digest, name in (line.split(maxsplit=1) for line in lines)}


def manifest(kind, version, body):
    return (f"# yaml-language-server: $schema=https://aka.ms/winget-manifest.{kind}.{SCHEMA}.schema.json\n\n"
            f"PackageIdentifier: {IDENTIFIER}\nPackageVersion: {version}\n{body}"
            f"ManifestType: {kind}\nManifestVersion: {SCHEMA}\n")


def winget(version, sums, url):
    installers = "".join(
        f"- Architecture: {architecture}\n  InstallerUrl: {url}/{name}\n  InstallerSha256: {sums[name].upper()}\n"
        for architecture in ARCHITECTURES if (name := f"FastACME.v{version}.win-{architecture}-setup.exe") in sums)
    if not installers:
        raise ValueError("SHA256SUMS.txt lists no installer.")
    return {
        f"{IDENTIFIER}.yaml": manifest("version", version, "DefaultLocale: en-US\n"),
        f"{IDENTIFIER}.installer.yaml": manifest("installer", version, f"""MinimumOSVersion: 10.0.14393.0
InstallerType: inno
Scope: machine
UpgradeBehavior: install
ElevationRequirement: elevatesSelf
Commands:
- wacs
ProductCode: '{PRODUCT}'
Installers:
{installers}"""),
        f"{IDENTIFIER}.locale.en-US.yaml": manifest("defaultLocale", version, f"""PackageLocale: en-US
Publisher: FastACME
PublisherUrl: https://github.com/michaelf-coding
PublisherSupportUrl: https://github.com/michaelf-coding/FastACME/issues
PackageName: FastACME
PackageUrl: https://github.com/michaelf-coding/FastACME
License: Apache-2.0
LicenseUrl: https://github.com/michaelf-coding/FastACME/blob/main/LICENSE
ShortDescription: ACME client for Windows with IIS support and scheduled renewals.
Description: >-
  FastACME requests, installs and renews TLS certificates from Let's Encrypt and other certificate
  authorities that support ACME. It works with IIS, the Windows certificate store and scripts, and
  supports many DNS providers through plugins. FastACME is based on simple-acme.
Moniker: fastacme
Tags:
- acme
- certificate
- iis
- letsencrypt
- ssl
- tls
ReleaseNotesUrl: {RELEASES}/tag/v{version}
"""),
    }


def chocolatey(version, sums, url):
    name = f"FastACME.v{version}.win-x64-setup.exe"
    values = {"$version$": version, "$url$": f"{url}/{name}", "$sha256$": sums[name]}
    source = Path(__file__).resolve().parent / "chocolatey"
    files = {}
    for path in sorted(p for p in source.rglob("*") if p.is_file()):
        text = path.read_text(encoding="utf-8")
        for key, value in values.items():
            text = text.replace(key, value)
        files[path.relative_to(source).as_posix()] = text
    return files


def main(arguments):
    if len(arguments) not in (3, 4) or not re.fullmatch(r"\d+\.\d+\.\d+", arguments[0]):
        print(__doc__, file=sys.stderr)
        return 2
    version, folder, output = arguments[:3]
    url = arguments[3] if len(arguments) == 4 else f"{RELEASES}/download/v{version}"
    sums = checksums(folder)
    for name, files in (("winget", winget(version, sums, url)), ("chocolatey", chocolatey(version, sums, url))):
        for path, text in files.items():
            target = Path(output) / name / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
