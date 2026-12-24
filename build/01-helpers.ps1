# Modified by the FastACME project from simple-acme.
# Shared functions and paths for the build scripts. Dot-sourced by build.ps1.

Add-Type -Assembly "System.IO.Compression.FileSystem"

function Status {
	param($Message)
	Write-Host ""
	Write-Host "------------------------------------" -ForegroundColor Green
	Write-Host $Message -ForegroundColor Green
	Write-Host "------------------------------------" -ForegroundColor Green
	Write-Host ""
}

function Invoke-Native {
	param(
		[Parameter(Mandatory = $true)] [string] $Description,
		[Parameter(Mandatory = $true)] [scriptblock] $Command
	)
	& $Command
	if ($LASTEXITCODE -ne 0) {
		throw "$Description failed with exit code $LASTEXITCODE."
	}
}

function Reset-Folder {
	param($Path)
	if (Test-Path $Path) {
		Remove-Item $Path -Recurse -Force
	}
	New-Item $Path -ItemType Directory | Out-Null
}

function Compress-Folder {
	param($Dir, $Target)
	foreach ($notice in "LICENSE", "ATTRIBUTION.md") {
		Copy-Item -LiteralPath (Join-Path $Root $notice) -Destination $Dir -ErrorAction Stop
	}
	if (Test-Path $Target) {
		Remove-Item $Target -Force
	}
	[IO.Compression.ZipFile]::CreateFromDirectory($Dir, $Target)
}

# The files of a client archive, without the notices.
function Copy-ClientFiles {
	param($Config, $Platform, $Target)
	$sourceDir = Join-Path $Publish "$Config/$Platform"
	$binary = "wacs.exe"
	$settings = "settings.json"
	if ($Platform -like "linux*") {
		$binary = "wacs"
		$settings = "settings.linux.json"
	}
	Copy-Item (Join-Path $sourceDir $binary) $Target
	Copy-Item (Join-Path $sourceDir $settings) (Join-Path $Target "settings_default.json")
	Copy-Item (Join-Path $Root "dist/*") $Target -Recurse
	Set-Content -Path (Join-Path $Target "version.txt") -Value "FastACME v$Version ($Platform, $Config, $Commit)"
}

function New-Archive {
	param($Dir, $Files, $Target)
	Reset-Folder $Temp
	foreach ($file in $Files) {
		Copy-Item (Join-Path $Dir $file) $Temp
	}
	Compress-Folder $Temp $Target
}

# Plugin ZIPs share one directory and load context. A later extraction
# must give the same result even for different builds with the same assembly name.
function Assert-PluginAssemblyIdentities {
	param($Plugins)
	$owners = @{}
	foreach ($plugin in $Plugins) {
		foreach ($file in $plugin.Files) {
			$owner = $owners[$file]
			if ($null -eq $owner) {
				$owners[$file] = $plugin
				continue
			}
			$first = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $owner.Folder $file)).Hash
			$next = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $plugin.Folder $file)).Hash
			if ($first -ne $next) {
				throw "Conflicting $file in $($owner.Name) ($first) and $($plugin.Name) ($next). Align the plugin dependencies."
			}
		}
	}
}

function Get-ProjectProperty {
	param($Project, $Name)
	[xml] $xml = Get-Content $Project -Raw
	$node = $xml.SelectSingleNode("//PropertyGroup/$Name")
	if ($null -eq $node -or [string]::IsNullOrWhiteSpace($node.InnerText)) {
		throw "Property $Name not found in $Project."
	}
	return $node.InnerText.Trim()
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$MainProject = Join-Path $Root "src/main/wacs.csproj"
$Version = Get-ProjectProperty $MainProject "Version"
$NetVersion = Get-ProjectProperty $MainProject "TargetFramework"
$Commit = (git -C $Root rev-parse HEAD)
$Temp = Join-Path $Root "out/temp"
$Publish = Join-Path $Root "out/publish"
$Out = Join-Path $Root "out/release"
$InstallerWork = Join-Path $Root "out/installer"
$UninstallerDir = Join-Path $InstallerWork "uninstaller"
$InstallerPlatforms = @("win-x64", "win-arm64")
