<#
.SYNOPSIS
Builds the FastACME release artifacts.

.DESCRIPTION
Publishes a self-contained client for each platform and configuration,
publishes the external plugins, packs the .NET tool package and writes
the release archives and a SHA256SUMS.txt file to out/release.

The release version is read from src/main/wacs.csproj. When -Tag is
given, the build stops unless the tag equals "v" followed by that
version.

.EXAMPLE
./build/build.ps1 -Platforms win-x64 -Configs Release -SkipPlugins -SkipNuGet
#>
[CmdletBinding()]
param (
	[string[]] $Platforms = @("win-x64", "win-x86", "win-arm64", "linux-x64", "linux-arm64"),
	[string[]] $Configs = @("Release", "ReleaseTrimmed"),
	[string] $Tag,
	[switch] $SkipPlugins,
	[switch] $SkipNuGet
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "01-helpers.ps1")

if (-not [string]::IsNullOrWhiteSpace($Tag) -and $Tag -ne "v$Version") {
	throw "Tag $Tag does not match project version $Version. Update <Version> in src/main/wacs.csproj or use tag v$Version."
}

& (Join-Path $PSScriptRoot "02-build.ps1")
& (Join-Path $PSScriptRoot "03-create-artifacts.ps1")

Status "FastACME $Version artifacts are in $Out"
