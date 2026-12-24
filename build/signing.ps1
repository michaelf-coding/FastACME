<#
.SYNOPSIS
Collects the files of a release that need an Authenticode signature, and puts the signed files back.

.DESCRIPTION
The signing service signs every file in out/signing/files between the two steps. Only files built
from this repository are signed. Third-party libraries in the plugin archives stay as published.

  ./build/signing.ps1 -Files Programs -Step Prepare
  (sign out/signing/files)
  ./build/signing.ps1 -Files Programs -Step Complete

.PARAMETER Files
Programs is the output of the Publish stage, Uninstaller the output of the Uninstaller stage and
Installers the output of the Installers stage of build.ps1.

.PARAMETER AllowMissingTimestamp
Accept signatures without a timestamp. For tests only: such a signature ends with its certificate.
#>
param(
	[Parameter(Mandatory)] [ValidateSet("Programs", "Uninstaller", "Installers")] [string] $Files,
	[Parameter(Mandatory)] [ValidateSet("Prepare", "Complete")] [string] $Step,
	[switch] $AllowMissingTimestamp
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "01-helpers.ps1")

$work = Join-Path $Root "out/signing"
$staging = Join-Path $work "files"
$list = Join-Path $work "files.json"

if ($Step -eq "Prepare") {
	$targets = @(switch ($Files) {
		"Programs" {
			Get-ChildItem (Join-Path $Publish "Release*/win-*/wacs.exe")
			Get-ChildItem (Join-Path $Publish "plugins/*/PKISharp.WACS.*.dll")
		}
		"Uninstaller" { Get-ChildItem (Join-Path $UninstallerDir "*.e32") }
		"Installers" { Get-ChildItem (Join-Path $Out "*-setup.exe") }
	})
	if ($targets.Count -eq 0) {
		throw "There are no files to sign."
	}
	Reset-Folder $work
	New-Item $staging -ItemType Directory | Out-Null
	# Archives that share a library must contain the same bytes, so each distinct file is signed once.
	$entries = foreach ($group in $targets | Group-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }) {
		$first = $group.Group[0]
		$extension = $first.Extension -eq ".dll" ? ".dll" : ".exe"
		$name = "$($group.Name.Substring(0, 16))-$($first.BaseName)$extension"
		Copy-Item -LiteralPath $first.FullName -Destination (Join-Path $staging $name)
		[pscustomobject] @{ Name = $name; Sha256 = $group.Name; Targets = @($group.Group.FullName) }
	}
	ConvertTo-Json @($entries) -Depth 3 | Set-Content -LiteralPath $list
	Status "$(@($entries).Count) files to sign"
	$entries | ForEach-Object { Write-Host $_.Name }
	return
}

$entries = @(Get-Content -LiteralPath $list -Raw | ConvertFrom-Json)
$publisher = $null
foreach ($entry in $entries) {
	$signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $staging $entry.Name)
	if ($signature.Status -ne "Valid") {
		throw "$($entry.Name) has no valid signature: $($signature.StatusMessage)"
	}
	if (-not $signature.TimeStamperCertificate -and -not $AllowMissingTimestamp) {
		throw "The signature of $($entry.Name) has no timestamp."
	}
	$publisher ??= $signature.SignerCertificate.Subject
	if ($signature.SignerCertificate.Subject -ne $publisher) {
		throw "$($entry.Name) is signed by $($signature.SignerCertificate.Subject). Expected $publisher."
	}
}
foreach ($entry in $entries) {
	foreach ($target in $entry.Targets) {
		if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $entry.Sha256) {
			throw "$target changed while it was being signed."
		}
		Copy-Item -LiteralPath (Join-Path $staging $entry.Name) -Destination $target -Force
	}
}
Remove-Item $work -Recurse -Force
Status "$($entries.Count) files signed by $publisher"
