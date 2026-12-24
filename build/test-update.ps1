<#
.SYNOPSIS
Tests wacs --update and --rollback with real builds and the installed reporter service.

.DESCRIPTION
Builds two versions with a temporary release key, installs the older one with a
running reporter service and updates it from a local folder. Requires administrator
or root rights. Changes the source files and the machine, so run it only on a
disposable machine.
#>
param(
	[ValidateSet("pluggable", "trimmed")] [string] $Kind = "pluggable",
	[string] $CollectorVersion = "1.3.0"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$work = Join-Path $root "out/update-test"
$old, $new, $broken = "90.0.0", "90.1.0", "90.2.0"
$config = if ($Kind -eq "trimmed") { "ReleaseTrimmed" } else { "Release" }
if ($IsWindows) {
	$rid, $executable, $program = "win-x64", "wacs.exe", (Join-Path $env:ProgramFiles "FastACME")
	$collectorArchive, $collectorData = "FastACME-Collector.v$CollectorVersion.win-x64.zip", (Join-Path $env:ProgramData "collector-test")
} else {
	# Hosted runners make /opt writable for every user, which the service installation refuses
	$rid, $executable, $program = "linux-x64", "wacs", "/srv/fastacme"
	$collectorArchive, $collectorData = "FastACME-Collector.v$CollectorVersion.linux-x64.tar.gz", "/var/lib/collector-test"
}
$wacs = Join-Path $program $executable
$journal = Join-Path $program "update-in-progress.json"
$installerKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E4D2B6C8-93A1-4F57-8C0E-2B7A61F5D309}_is1"

function Assert {
	param([bool] $Condition, [string] $Message)
	if (-not $Condition) { throw "Failed: $Message" }
	Write-Host "OK: $Message" -ForegroundColor Green
}

function Invoke-Wacs {
	param([string[]] $Arguments, [switch] $Fails)
	Write-Host "> wacs $Arguments"
	$output = $null | & $wacs @Arguments 2>&1 | Out-String
	Write-Host $output
	if (($LASTEXITCODE -ne 0) -ne $Fails) { throw "wacs $Arguments returned $LASTEXITCODE." }
	return $output
}

function Assert-Installed {
	param([string] $Version, [string] $When)
	$output = Invoke-Wacs "--version"
	Assert ($output -match "Software version $([regex]::Escape($Version)) ") "version $Version is installed $When"
	Assert ((Get-Content (Join-Path $program "version.txt") -Raw).StartsWith("FastACME v$Version ")) "version.txt matches"
	if ($IsWindows) {
		$active = (Get-Service FastACMEReporter).Status -eq "Running"
	} else {
		systemctl is-active --quiet fastacme-reporter.service
		$active = $LASTEXITCODE -eq 0
	}
	Assert $active "the reporter service is running"
	if ($IsWindows) {
		Assert ((Get-ItemProperty $installerKey).DisplayVersion -eq $Version) "Windows lists version $Version"
	}
	Assert (-not (Test-Path $journal)) "no update is in progress"
	Assert (-not (Get-ChildItem $program -Recurse -Filter "*.fastacme-new")) "no temporary files are left"
}

function Build-Version {
	param([string] $Version)
	$project = Join-Path $root "src/main/wacs.csproj"
	$text = Get-Content $project -Raw
	$text = $text -replace "<Version>[^<]*<", "<Version>$Version<" -replace "<(Assembly|File)Version>[^<]*<", "<`$1Version>$Version.0<"
	Set-Content $project $text -NoNewline
	& (Join-Path $root "build/build.ps1") -Platforms $rid -Configs $config -SkipPlugins -SkipNuGet -SkipInstaller | Out-Host
	Copy-Item (Join-Path $root "out/release/FastACME.v$Version.$rid.$Kind.zip") $work
}

function New-Release {
	param([string] $Version)
	$folder = Join-Path $work "release-$Version"
	New-Item $folder -ItemType Directory | Out-Null
	$name = "FastACME.v$Version.$rid.$Kind.zip"
	Copy-Item (Join-Path $work $name) $folder
	$archive = Get-Item (Join-Path $folder $name)
	$manifest = [ordered] @{
		v = 1; product = "fastacme"; version = $Version; published = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
		notes = "https://github.com/michaelf-coding/FastACME/releases/tag/v$Version"
		security = $false; oneClick = $true; rollbackSafe = $true; minUpdateFrom = $old; requires = @{}
		files = @([ordered] @{
			name = $name; kind = $Kind; rid = $rid; size = $archive.Length
			sha256 = (Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant()
		})
	}
	$bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $manifest -Depth 5))
	[IO.File]::WriteAllBytes((Join-Path $folder "update-manifest.json"), $bytes)
	[IO.File]::WriteAllBytes((Join-Path $folder "update-manifest.json.sig"), $key.SignData($bytes,
		[Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence))
	return $folder
}

if (Test-Path $program) { throw "$program exists already." }
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item $work -ItemType Directory | Out-Null

# Trust a temporary key in the test builds
$key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
$source = Join-Path $root "src/main.lib/Updates/UpdateManifest.cs"
$public = [Convert]::ToBase64String($key.ExportSubjectPublicKeyInfo())
$text = ([regex] '(?<=ReleaseKeys =\s*\[\s*")[^"]+').Replace((Get-Content $source -Raw), $public, 1)
Assert $text.Contains($public) "the test builds trust the temporary key"
Set-Content $source $text -NoNewline
Build-Version $old
Build-Version $new

# An archive whose executable is not the version that it claims to be
$folder = Join-Path $work "broken"
Expand-Archive (Join-Path $work "FastACME.v$new.$rid.$Kind.zip") $folder
Set-Content (Join-Path $folder "version.txt") "FastACME v$broken ($rid, $config, test)"
Compress-Archive (Join-Path $folder "*") (Join-Path $work "FastACME.v$broken.$rid.$Kind.zip")

$release, $brokenRelease = (New-Release $new), (New-Release $broken)

# Install the older version and pair it with a collector. The registry values are those of the Windows installer.
if ($IsWindows) {
	New-Item $installerKey -Force | Out-Null
	Set-ItemProperty $installerKey InstallLocation "$program\"
	Set-ItemProperty $installerKey DisplayVersion $old
}
Expand-Archive (Join-Path $work "FastACME.v$old.$rid.$Kind.zip") $program
$collectorFolder = Join-Path $work "collector"
New-Item $collectorFolder -ItemType Directory | Out-Null
$download = Join-Path $work $collectorArchive
Invoke-WebRequest "https://github.com/michaelf-coding/FastACME-Collector/releases/download/v$CollectorVersion/$collectorArchive" -OutFile $download
if ($IsWindows) {
	Expand-Archive $download $collectorFolder
} else {
	chmod 755 $wacs
	tar -xzf $download -C $collectorFolder
}
$collector = (Get-ChildItem $collectorFolder -Recurse -File | Where-Object { $_.Name -in "FastACME.Collector", "FastACME.Collector.exe" } | Select-Object -First 1).FullName
& $collector init --data $collectorData --port 7555 --name localhost
$token = (& $collector key --data $collectorData | Where-Object { $_ -like "fac1.*" })
$server = Start-Process $collector @("serve", "--data", $collectorData) -PassThru -RedirectStandardOutput (Join-Path $work "collector.log")
try {
	Start-Sleep -Seconds 5
	"127.0.0.1", "7555", $token | & $wacs --collector setup
	if ($LASTEXITCODE -ne 0) { throw "Pairing failed." }
	Invoke-Wacs "--collector", "install" | Out-Null
	Assert-Installed $old "at the start"

	$output = Invoke-Wacs "--update", "--check", "--fromfolder", $release
	Assert $output.Contains($new) "the check names the new version"
	Assert-Installed $old "after a check"

	Invoke-Wacs "--update", "--yes", "--fromfolder", $release | Out-Null
	Assert-Installed $new "after the update"

	Invoke-Wacs "--update", "--yes", "--fromfolder", $brokenRelease -Fails | Out-Null
	Assert-Installed $new "after an update that failed"

	Invoke-Wacs "--rollback", "--yes" | Out-Null
	Assert-Installed $old "after the rollback"

	# The new version is tested and observed for several seconds before the update is complete
	$update = Start-Process $wacs @("--update", "--yes", "--fromfolder", $release) -PassThru -RedirectStandardOutput (Join-Path $work "interrupted.log")
	for ($i = 0; $i -lt 1200 -and -not (Test-Path $journal); $i++) { Start-Sleep -Milliseconds 100 }
	Start-Sleep -Milliseconds 500
	Stop-Process $update -Force
	$update.WaitForExit()
	Assert (Test-Path $journal) "the update was interrupted"
	Invoke-Wacs "--version" | Out-Null
	Assert-Installed $old "after an interrupted update"
} finally {
	Get-Content (Join-Path $work "collector.log") | Write-Host
	Stop-Process $server -Force
}
