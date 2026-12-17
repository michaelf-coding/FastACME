# Modified by the FastACME project from simple-acme.
# Writes the release archives and SHA256SUMS.txt to out/release.

function New-ClientArchive {
	param($Config, $Platform)

	$postfix = "pluggable"
	if ($Config -eq "ReleaseTrimmed") {
		$postfix = "trimmed"
	}
	$sourceDir = Join-Path $Publish "$Config/$Platform"
	$binary = "wacs.exe"
	$settings = "settings.json"
	if ($Platform -like "linux*") {
		$binary = "wacs"
		$settings = "settings.linux.json"
	}

	Reset-Folder $Temp
	Copy-Item (Join-Path $sourceDir $binary) $Temp
	Copy-Item (Join-Path $sourceDir $settings) (Join-Path $Temp "settings_default.json")
	Copy-Item (Join-Path $Root "dist/*") $Temp -Recurse
	Set-Content -Path (Join-Path $Temp "version.txt") -Value "FastACME v$Version ($Platform, $Config, $Commit)"
	Compress-Folder $Temp (Join-Path $Out "FastACME.v$Version.$Platform.$postfix.zip")
}

function New-PluginArchive {
	param($Plugin)

	New-Archive $Plugin.Folder $Plugin.Files (Join-Path $Out "$($Plugin.Name).v$Version.zip")

	# Native GnuTLS libraries used by the FTP plugin
	if ($Plugin.Name -eq "plugin.validation.http.ftp") {
		$gnuTls = @(
			"libgcc_s_seh-1.dll",
			"libgmp-10.dll",
			"libgnutls-30.dll",
			"libhogweed-6.dll",
			"libnettle-8.dll",
			"libwinpthread-1.dll")
		$available = $gnuTls | Where-Object { Test-Path (Join-Path $Plugin.Folder $_) }
		if ($available.Count -gt 0) {
			New-Archive $Plugin.Folder $available (Join-Path $Out "gnutls.v$Version.x64.zip")
		}
	}
}

foreach ($config in $Configs) {
	foreach ($platform in $Platforms) {
		Status "Package $platform $config"
		New-ClientArchive $config $platform
	}
}

if (-not $SkipPlugins) {
	$plugins = Import-CliXml -Path (Join-Path $Publish "plugins.xml")
	foreach ($plugin in $plugins) {
		Status "Package $($plugin.Name)"
		New-PluginArchive $plugin
	}
}

Remove-Item $Temp -Recurse -Force

# Checksums in the format read by sha256sum -c
$sums = Get-ChildItem $Out -File |
	Where-Object { $_.Name -ne "SHA256SUMS.txt" } |
	Sort-Object Name |
	ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)" }
[IO.File]::WriteAllText((Join-Path $Out "SHA256SUMS.txt"), ($sums -join "`n") + "`n")

Status "Artifacts created"
Get-Content (Join-Path $Out "SHA256SUMS.txt")
