# Modified by the FastACME project from simple-acme.
# Publishes the client and plugins to out/publish and packs the tool package.

# Run this script directly with -RestoreOnly to verify the entire release
# matrix, or -UpdateLockFiles to regenerate the locks for review.
param([switch] $RestoreOnly, [switch] $UpdateLockFiles)

$releaseProps = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "ReleaseLock.props") -ErrorAction Stop).Path
if ($RestoreOnly -or $UpdateLockFiles) {
	. (Join-Path $PSScriptRoot "01-helpers.ps1")
	$RestoreOnly = $true
	$SkipPlugins = $false
	$SkipNuGet = $false
	$Platforms = (Get-ProjectProperty $MainProject "RuntimeIdentifiers").Split(";")
	$Configs = @("Release", "ReleaseTrimmed")
} else {
	Reset-Folder $Publish
	Reset-Folder $Out
	Reset-Folder $Temp
}

function Restore-ReleaseProject {
	param($Project, [string[]] $Properties, [string] $Variant = "")
	$name = [IO.Path]::GetFileNameWithoutExtension($Project)
	$lock = Join-Path $PSScriptRoot "locks/$name$Variant.lock.json"
	$arguments = @("restore", $Project, "-p:CustomAfterMicrosoftCommonTargets=$releaseProps",
		"-p:ReleaseProjectName=$name", "-p:ReleaseLockFile=$lock") + $Properties
	if ($UpdateLockFiles) {
		$arguments += "--force-evaluate"
	} else {
		# NuGet can create a missing lock even in locked mode.
		if (-not (Test-Path -LiteralPath $lock -PathType Leaf)) {
			throw "Missing release lock $lock. Run ./build/02-build.ps1 -UpdateLockFiles and review the changes."
		}
		$arguments += "--locked-mode"
	}
	Invoke-Native "dotnet restore $name$Variant" { dotnet @arguments }
}

# Self-contained client for each configuration and platform
foreach ($platform in $Platforms) {
	foreach ($config in $Configs) {
		# The Linux client references Kestrel. Each OS graph covers all
		# architectures listed in RuntimeIdentifiers and both configurations.
		$variant = if ($platform.StartsWith("linux-")) { ".linux" } else { ".win" }
		Restore-ReleaseProject $MainProject @("-p:Configuration=$config", "-p:RuntimeIdentifier=$platform", "-p:SelfContained=true") $variant
		if ($RestoreOnly) { continue }
		Status "Publish $platform $config"
		$target = Join-Path $Publish "$config/$platform"
		$arguments = @("publish", $MainProject, "--no-restore", "-c", $config, "-r", $platform, "--self-contained", "-o", $target)
		if ($config.EndsWith("Trimmed")) {
			$arguments += "/p:WarningLevel=0"
		}
		Invoke-Native "dotnet publish $platform $config" { dotnet @arguments }
	}
}

# External plugins. Each archive holds only the libraries that the
# client does not already ship.
if (-not $SkipPlugins) {
	$libProject = Join-Path $Root "src/main.lib/wacs.lib.csproj"
	Restore-ReleaseProject $libProject @("-p:Configuration=Release", "-p:RuntimeIdentifier=win-x64")
	if (-not $RestoreOnly) {
		Status "Publish reference library"
		$referenceDir = Join-Path $Publish "reference"
		Invoke-Native "dotnet publish wacs.lib" { dotnet publish $libProject --no-restore -c Release -r win-x64 -o $referenceDir }
		$referenceFiles = (Get-ChildItem $referenceDir).Name
	}

	$pluginFolders = Get-ChildItem (Join-Path $Root "src") -Directory -Filter "plugin.*" |
		Where-Object { -not ($_.Name -like "*.common.*") -and -not ($_.Name -like "*.reference") }

	$plugins = @()
	foreach ($folder in $pluginFolders) {
		$project = Join-Path $folder.FullName "wacs.$($folder.Name.Replace('plugin.', '')).csproj"
		Restore-ReleaseProject $project @("-p:Configuration=Release")
		if ($RestoreOnly) { continue }
		Status "Publish $($folder.Name)"
		$pluginDir = Join-Path $Publish "plugins/$($folder.Name)"
		Invoke-Native "dotnet publish $($folder.Name)" { dotnet publish $project --no-restore -c Release -o $pluginDir }
		$files = (Get-ChildItem $pluginDir -Filter *.dll).Name | Where-Object { -not ($referenceFiles -contains $_) }
		Write-Host "Detected files: $files" -ForegroundColor Green
		$plugins += [pscustomobject]@{ Name = $folder.Name; Folder = $pluginDir; Files = @($files) }
	}
	if (-not $RestoreOnly) {
		Assert-PluginAssemblyIdentities $plugins
		Export-CliXml -InputObject $plugins -Path (Join-Path $Publish "plugins.xml")
	}
}

# .NET tool package
if (-not $SkipNuGet) {
	$toolProperties = @("-p:PublishSingleFile=false", "-p:PublishReadyToRun=false", "-p:RuntimeIdentifiers=")
	Restore-ReleaseProject $MainProject ($toolProperties + "-p:Configuration=Release") ".tool"
	if (-not $RestoreOnly) {
		Status "Pack .NET tool"
		Invoke-Native "dotnet pack" {
			dotnet pack $MainProject --no-restore -c Release -o $Out @toolProperties
		}
	}
}

if ($RestoreOnly) { return }
Status "Build complete"
