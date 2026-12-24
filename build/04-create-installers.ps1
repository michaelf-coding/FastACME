# Writes the Windows installers to out/release. Requires Inno Setup 6.
# With -UninstallerOnly it writes only the uninstaller program, which has to be signed
# before the installers are compiled. Without that step the uninstaller is not signed.
param([switch] $UninstallerOnly)

function Find-InnoSetup {
	$candidates = @(
		foreach ($folder in ${env:ProgramFiles(x86)}, $env:ProgramFiles) {
			if ($folder) { Join-Path $folder "Inno Setup 6/ISCC.exe" }
		}
		(Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source
	)
	$compiler = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
	if (-not $compiler) {
		throw "Inno Setup 6 was not found. Install it from https://jrsoftware.org/isdl.php or pass -SkipInstaller."
	}
	return $compiler
}

# The name that the program shows for a plugin, or the short name when it has no other.
# Returns nothing for plugins that are also built into the client.
function Get-PluginLabel {
	param($Name)
	$code = Get-ChildItem (Join-Path $Root "src/$Name") -Filter *.cs -File | Get-Content -Raw | Out-String
	$plugin = [regex]::Match($code, '\[IPlugin\.Plugin.*?\)\]', "Singleline").Value
	if (-not $plugin) {
		throw "No plugin definition found in src/$Name."
	}
	if ($plugin -notmatch 'External = true') {
		return $null
	}
	if ($plugin -cnotmatch '\bName = "(?<label>[^"]+)"' -and $plugin -notmatch '"[0-9a-f-]{36}",\s*"(?<label>[^"]+)"') {
		throw "No name found for the plugin in src/$Name."
	}
	$label = $Matches["label"]
	if ($plugin -match 'Provider = "(?<provider>[^"]+)"' -and $Matches["provider"] -ne $label) {
		$label += " ($($Matches["provider"]))"
	}
	return $label
}

# One optional component for each plugin archive
function Write-PluginScript {
	param($Target)
	$groups = [ordered] @{ "validation.dns" = "dns"; "validation.http" = "http"; "store" = "store" }
	$titles = @{ dns = "DNS validation"; http = "HTTP validation"; store = "Certificate stores" }
	$components = @("[Components]")
	$files = @("[Files]")
	$known = @{}
	$plugins = Import-CliXml -Path (Join-Path $Publish "plugins.xml")
	foreach ($plugin in $plugins) {
		$label = Get-PluginLabel $plugin.Name
		if (-not $label) { continue }
		$kind = $groups.Keys | Where-Object { $plugin.Name.StartsWith("plugin.$_.") } | Select-Object -First 1
		$library = @($plugin.Files | Where-Object { $_ -match '^PKISharp\.WACS\.Plugins\.\w+Plugins\.\w+\.dll$' })
		if (-not $kind -or $library.Count -ne 1) {
			throw "Unable to add $($plugin.Name) to the installer."
		}
		$group = $groups[$kind]
		if (-not $known.ContainsKey($group)) {
			$known[$group] = $true
			$components += "Name: ""$group""; Description: ""$($titles[$group])""; Flags: disablenouninstallwarning"
		}
		$component = "$group\$($plugin.Name.Split('.')[-1])"
		$components += "Name: ""$component""; Description: ""$label""; Flags: disablenouninstallwarning"
		foreach ($file in $plugin.Files) {
			$source = Join-Path $Publish "plugins/$($plugin.Name)/$file"
			$files += "Source: ""$source""; DestDir: ""{app}""; Flags: ignoreversion; Check: PluginWanted('$component', '$($library[0])')"
		}
	}
	Set-Content -LiteralPath $Target -Value ($components + "" + $files) -Encoding utf8BOM
}

$compiler = Find-InnoSetup
$script = Join-Path $PSScriptRoot "installer/fastacme.iss"
$pluginScript = Join-Path $InstallerWork "plugins.iss"
if ($UninstallerOnly) {
	Reset-Folder $InstallerWork
	New-Item $UninstallerDir -ItemType Directory | Out-Null
} else {
	New-Item $InstallerWork -ItemType Directory -Force | Out-Null
}
if (-not $SkipPlugins) {
	Write-PluginScript $pluginScript
} else {
	Set-Content -LiteralPath $pluginScript -Value "; No plugins" -Encoding utf8BOM
}
$signed = Test-Path (Join-Path $UninstallerDir "*.e32")

foreach ($platform in $InstallerPlatforms | Where-Object { $Platforms -contains $_ }) {
	Status "Installer $platform"
	$source = Join-Path $InstallerWork $platform
	Reset-Folder $source
	Copy-ClientFiles "Release" $platform $source
	foreach ($notice in "LICENSE", "ATTRIBUTION.md") {
		Copy-Item -LiteralPath (Join-Path $Root $notice) -Destination $source
	}
	$arguments = @("/Qp", "/DAppVersion=$Version", "/DFileVersion=$(($Version -split '-')[0]).0", "/DArchitecture=$($platform.Substring(4))",
		"/DSourceDir=$source", "/DPlugins=$pluginScript", "/DOutputDir=$Out", $script)
	if ($UninstallerOnly -or $signed) {
		$arguments += "/DSignedUninstallerDir=$UninstallerDir"
	}
	if ($UninstallerOnly) {
		# The compiler writes the uninstaller and stops, because it is not signed yet.
		$before = @(Get-ChildItem $UninstallerDir -Filter *.e32).Count
		& $compiler @arguments
		$added = @(Get-ChildItem $UninstallerDir -Filter *.e32).Count - $before
		if ($LASTEXITCODE -eq 0 -or ($added -eq 0 -and $before -eq 0)) {
			throw "Inno Setup did not write an uninstaller to sign."
		}
		$global:LASTEXITCODE = 0
	} else {
		Invoke-Native "Inno Setup $platform" { & $compiler @arguments }
	}
}

if (-not $UninstallerOnly) {
	Status "Installers created"
}
