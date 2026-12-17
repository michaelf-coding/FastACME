# Modified by the FastACME project from simple-acme.
# Publishes the client and plugins to out/publish and packs the tool package.

Reset-Folder $Publish
Reset-Folder $Out
Reset-Folder $Temp

Status "Restore $MainProject"
Invoke-Native "dotnet restore" { dotnet restore $MainProject }

# Self-contained client for each configuration and platform
foreach ($platform in $Platforms) {
	foreach ($config in $Configs) {
		Status "Publish $platform $config"
		$target = Join-Path $Publish "$config/$platform"
		$arguments = @("publish", $MainProject, "-c", $config, "-r", $platform, "--self-contained", "-o", $target)
		if ($config.EndsWith("Trimmed")) {
			$arguments += "/p:WarningLevel=0"
		}
		Invoke-Native "dotnet publish $platform $config" { dotnet @arguments }
	}
}

# External plugins. Each archive holds only the libraries that the
# client does not already ship.
if (-not $SkipPlugins) {
	Status "Publish reference library"
	$referenceDir = Join-Path $Publish "reference"
	$libProject = Join-Path $Root "src/main.lib/wacs.lib.csproj"
	Invoke-Native "dotnet publish wacs.lib" { dotnet publish $libProject -c Release -r win-x64 -o $referenceDir }
	$referenceFiles = (Get-ChildItem $referenceDir).Name

	$pluginFolders = Get-ChildItem (Join-Path $Root "src") -Directory -Filter "plugin.*" |
		Where-Object { -not ($_.Name -like "*.common.*") -and -not ($_.Name -like "*.reference") }

	$plugins = @()
	foreach ($folder in $pluginFolders) {
		Status "Publish $($folder.Name)"
		$project = Join-Path $folder.FullName "wacs.$($folder.Name.Replace('plugin.', '')).csproj"
		$pluginDir = Join-Path $Publish "plugins/$($folder.Name)"
		Invoke-Native "dotnet publish $($folder.Name)" { dotnet publish $project -c Release -o $pluginDir }
		$files = (Get-ChildItem $pluginDir -Filter *.dll).Name | Where-Object { -not ($referenceFiles -contains $_) }
		Write-Host "Detected files: $files" -ForegroundColor Green
		$plugins += [pscustomobject]@{ Name = $folder.Name; Folder = $pluginDir; Files = @($files) }
	}
	Export-CliXml -InputObject $plugins -Path (Join-Path $Publish "plugins.xml")
}

# .NET tool package
if (-not $SkipNuGet) {
	Status "Pack .NET tool"
	Invoke-Native "dotnet pack" {
		dotnet pack $MainProject -c Release -o $Out /p:PublishSingleFile=false /p:PublishReadyToRun=false /p:RuntimeIdentifiers=
	}
}

Status "Build complete"
