# Modified by the FastACME project from simple-acme.
# Writes the release archives to out/release.

function New-ClientArchive {
	param($Config, $Platform)

	$postfix = "pluggable"
	if ($Config -eq "ReleaseTrimmed") {
		$postfix = "trimmed"
	}

	Reset-Folder $Temp
	Copy-ClientFiles $Config $Platform $Temp
	Compress-Folder $Temp (Join-Path $Out "FastACME.v$Version.$Platform.$postfix.zip")
}

function New-PluginArchive {
	param($Plugin)

	New-Archive (Join-Path $Publish "plugins/$($Plugin.Name)") $Plugin.Files (Join-Path $Out "$($Plugin.Name).v$Version.zip")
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

Status "Archives created"
