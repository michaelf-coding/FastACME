<#
.SYNOPSIS
Builds the x64 installer and signs it with a temporary certificate, in the order of the release workflow.

.DESCRIPTION
Requires administrator rights and Inno Setup 6. Adds the certificate to the trusted roots of the
machine, so run it only on a disposable machine.
#>
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=FastACME installer test" -CertStoreLocation Cert:\CurrentUser\My
$public = Join-Path ([IO.Path]::GetTempPath()) "fastacme-test.cer"
Export-Certificate -Cert $certificate -FilePath $public | Out-Null
foreach ($store in "Root", "TrustedPublisher") {
	Import-Certificate -FilePath $public -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
}

function Invoke-Stage {
	param($Stage)
	& (Join-Path $PSScriptRoot "build.ps1") -Platforms win-x64 -Configs Release -SkipNuGet -Stage $Stage
}

function Invoke-Signing {
	param($Files)
	& (Join-Path $PSScriptRoot "signing.ps1") -Files $Files -Step Prepare
	foreach ($file in Get-ChildItem (Join-Path $root "out/signing/files")) {
		Set-AuthenticodeSignature -LiteralPath $file.FullName -Certificate $certificate -HashAlgorithm SHA256 | Out-Null
	}
	& (Join-Path $PSScriptRoot "signing.ps1") -Files $Files -Step Complete -AllowMissingTimestamp
}

Invoke-Stage Publish
Invoke-Signing Programs
Invoke-Stage Uninstaller
Invoke-Signing Uninstaller
Invoke-Stage Archives
Invoke-Stage Installers
Invoke-Signing Installers
Invoke-Stage Checksums

# The archives must contain the signed files.
$check = Join-Path $root "out/signing-check"
Expand-Archive (Join-Path $root "out/release/FastACME.v*.win-x64.pluggable.zip" -Resolve) $check
Expand-Archive (Join-Path $root "out/release/plugin.validation.dns.route53.v*.zip" -Resolve) $check -Force
foreach ($file in "wacs.exe", "PKISharp.WACS.Plugins.ValidationPlugins.Route53.dll") {
	if ((Get-AuthenticodeSignature (Join-Path $check $file)).SignerCertificate.Thumbprint -ne $certificate.Thumbprint) {
		throw "$file is not signed in the release archive."
	}
}
