<#
.SYNOPSIS
Packs the Chocolatey package for the installer in out/release, installs it and removes it.

.DESCRIPTION
Requires administrator rights and Chocolatey. Run it only on a disposable machine. Also checks the
WinGet manifests when WinGet is available.
#>
$ErrorActionPreference = "Stop"

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$release = Join-Path $root "out/release"
$packages = Join-Path $root "out/packages"
$wacs = Join-Path $env:ProgramFiles "FastACME\wacs.exe"
$version = (Get-Item (Join-Path $release "*win-x64-setup.exe")).VersionInfo.ProductVersion.Trim()

function Invoke-Checked {
	param([scriptblock] $Command)
	& $Command
	if ($LASTEXITCODE -ne 0) { throw "$Command failed with exit code $LASTEXITCODE." }
}

# Packages are written for stable versions only. A candidate is tested under the version of its release.
if ($version.Contains("-")) {
	$stable = $version.Split("-")[0]
	$renamed = Join-Path $root "out/release-$stable"
	New-Item $renamed -ItemType Directory -Force | Out-Null
	Get-ChildItem $release -Filter "*-setup.exe" | ForEach-Object {
		Copy-Item $_.FullName (Join-Path $renamed $_.Name.Replace("v$version.", "v$stable."))
	}
	Get-ChildItem $renamed -Filter "*-setup.exe" | ForEach-Object {
		"$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)"
	} | Set-Content (Join-Path $renamed "SHA256SUMS.txt")
	$version, $release = $stable, $renamed
}

Invoke-Checked { python (Join-Path $PSScriptRoot "write_packages.py") $version $release $packages ([uri] $release).AbsoluteUri }
Invoke-Checked { choco pack (Join-Path $packages "chocolatey/fastacme.nuspec") --outputdirectory $packages }
Invoke-Checked { choco install fastacme --source $packages --yes --no-progress --params "'/Components:dns\route53'" }
if (-not (Test-Path (Join-Path (Split-Path $wacs) "PKISharp.WACS.Plugins.ValidationPlugins.Route53.dll"))) {
	throw "The package parameter did not install the plugin."
}
Invoke-Checked { & $wacs --version }
Invoke-Checked { choco uninstall fastacme --yes }
for ($i = 0; $i -lt 60 -and (Test-Path $wacs); $i++) { Start-Sleep -Seconds 1 }
if (Test-Path $wacs) { throw "The program was not removed." }

if (Get-Command winget -ErrorAction SilentlyContinue) {
	$manifests = Join-Path $root "out/winget"
	Invoke-Checked { python (Join-Path $PSScriptRoot "write_packages.py") $version $release $manifests }
	Invoke-Checked { winget validate --manifest (Join-Path $manifests "winget") --disable-interactivity }
} else {
	Write-Host "WinGet is not available. The manifests were not validated."
}
