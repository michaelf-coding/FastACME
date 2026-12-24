<#
.SYNOPSIS
Installs, upgrades and removes FastACME with the Windows installer and checks each step.

.DESCRIPTION
Requires administrator rights. Installs a service, changes the system PATH and pairs a local
collector, so run it only on a disposable machine.
#>
param(
	[Parameter(Mandatory)] [string] $Installer,
	[string] $CollectorVersion = "1.5.0",
	# Check that the installed programs are signed by the publisher of the installer.
	[switch] $Signed
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$logs = (New-Item (Join-Path $root "out/logs") -ItemType Directory -Force).FullName
$program = Join-Path $env:ProgramFiles "FastACME"
$wacs = Join-Path $program "wacs.exe"
$route53 = Join-Path $program "PKISharp.WACS.Plugins.ValidationPlugins.Route53.dll"
$uninstallKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E4D2B6C8-93A1-4F57-8C0E-2B7A61F5D309}_is1"
$environmentKey = "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
$version = (Get-Item $Installer).VersionInfo.ProductVersion.Trim()

function Assert {
	param([bool] $Condition, [string] $Message)
	if (-not $Condition) { throw "Failed: $Message" }
	Write-Host "OK: $Message" -ForegroundColor Green
}

function Invoke-Setup {
	param([string] $Name, [string[]] $Options = @(), [string] $File = $Installer)
	$arguments = @("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/LOG=""$logs\$Name.log""") + $Options
	return (Start-Process $File $arguments -Wait -PassThru).ExitCode
}

# The unexpanded value, because Setup must keep the variables in it.
function Get-SystemPath {
	$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($environmentKey)
	return $key.GetValue("Path", "", "DoNotExpandEnvironmentNames")
}

function Get-RenewalTask {
	return @(Get-ScheduledTask | Where-Object { $_.Actions | Where-Object { $_.PSObject.Properties['Execute'] -and "$($_.Execute)".Trim('"') -eq $wacs } })
}

if (Test-Path $program) { throw "$program exists already." }
$path = Get-SystemPath

Write-Host "== Install"
Assert ((Invoke-Setup "install" "/COMPONENTS=""dns\route53""") -eq 0) "the installation succeeds"
Assert ((& $wacs --version | Out-String) -match "Software version $([regex]::Escape($version)) ") "version $version runs"
Assert ((Get-Content (Join-Path $program "version.txt") -Raw).StartsWith("FastACME v$version ")) "version.txt matches"
Assert (Test-Path $route53) "the selected plugin is installed"
Assert (@(Get-ChildItem $program -Filter "PKISharp.WACS.Plugins.*Plugins.*.dll").Count -eq 1) "other plugins are not installed"
Assert ((& $wacs --help --closeonfinish | Out-String) -match "Route ?53") "the plugin is loaded"
Assert ((Get-SystemPath) -eq "$($path.TrimEnd(';'));$program") "the system PATH contains the program"
Assert ((Get-ItemProperty $uninstallKey).DisplayVersion -eq $version) "Windows lists version $version"
$access = (Get-Acl $program).Access | Where-Object {
	$_.IdentityReference -match "\\(Users|Authenticated Users)$|^Everyone$" -and "$($_.FileSystemRights)" -match "Write|Modify|FullControl"
}
Assert (-not $access) "users cannot change the program folder"
if ($Signed) {
	$publisher = (Get-AuthenticodeSignature $Installer).SignerCertificate.Subject
	foreach ($file in $wacs, $route53, (Join-Path $program "unins000.exe")) {
		$signature = Get-AuthenticodeSignature $file
		Assert ($signature.Status -eq "Valid" -and $signature.SignerCertificate.Subject -eq $publisher) "$(Split-Path $file -Leaf) is signed"
	}
}

Write-Host "== Pair a collector and create the scheduled task"
$work = (New-Item (Join-Path $root "out/installer-test") -ItemType Directory).FullName
$archive = "FastACME-Collector.v$CollectorVersion.win-x64.zip"
Invoke-WebRequest "https://github.com/michaelf-coding/FastACME-Collector/releases/download/v$CollectorVersion/$archive" -OutFile (Join-Path $work $archive)
Expand-Archive (Join-Path $work $archive) (Join-Path $work "collector")
$collector = (Get-ChildItem $work -Recurse -Filter "FastACME.Collector.exe" | Select-Object -First 1).FullName
$data = Join-Path $env:ProgramData "collector-test"
& $collector init --data $data --port 7555 --name localhost
$token = (& $collector key --data $data | Where-Object { $_ -like "fac1.*" })
$server = Start-Process $collector @("serve", "--data", $data) -PassThru -RedirectStandardOutput "$logs\collector.log"
try {
	Start-Sleep -Seconds 5
	"127.0.0.1", "7555", $token | & $wacs --collector setup
	if ($LASTEXITCODE -ne 0) { throw "Pairing failed." }
	& $wacs --collector install
	Assert ((Get-Service FastACMEReporter).Status -eq "Running") "the reporter service is running"
	$null | & $wacs --setuptaskscheduler --test --closeonfinish
	Assert (@(Get-RenewalTask).Count -eq 1) "the scheduled task exists"

	Write-Host "== Upgrade"
	Set-Content $route53 "outdated"
	Set-Content (Join-Path $program "settings.json") (Get-Content (Join-Path $program "settings_default.json") -Raw)
	$settings = (Get-FileHash (Join-Path $program "settings.json")).Hash
	Assert ((Invoke-Setup "upgrade" "/COMPONENTS=""http\rest""") -eq 0) "the upgrade succeeds"
	Assert ((Get-Item $route53).Length -gt 100) "an installed plugin is updated without being selected"
	Assert (Test-Path (Join-Path $program "PKISharp.WACS.Plugins.ValidationPlugins.Rest.dll")) "a plugin can be added"
	Assert ((Get-FileHash (Join-Path $program "settings.json")).Hash -eq $settings) "settings are kept"
	Assert ((Get-Service FastACMEReporter).Status -eq "Running") "the reporter service runs again"
	Assert (@(Get-RenewalTask).Count -eq 1) "the scheduled task is kept"
	Assert ((Get-SystemPath) -eq "$($path.TrimEnd(';'));$program") "the system PATH contains the program once"

	Write-Host "== Refused"
	# A handle without write sharing stands in for a running program
	$handle = [IO.File]::Open($wacs, "Open", "Read", "Read")
	try {
		Assert ((Invoke-Setup "in-use") -ne 0) "Setup stops while the program is in use"
	} finally {
		$handle.Dispose()
	}
	Assert ((Get-Service FastACMEReporter).Status -eq "Running") "the reporter service runs after a refused installation"
	Stop-Service FastACMEReporter
	Move-Item $wacs "$wacs.saved"
	Copy-Item (Join-Path $PSHOME "pwsh.exe") $wacs
	$newer = (Get-Item $wacs).VersionInfo.FileVersion
	Assert ((Invoke-Setup "downgrade") -ne 0) "Setup does not replace a newer version"
	Assert ((Get-Item $wacs).VersionInfo.FileVersion -eq $newer) "the newer version is unchanged"
	Move-Item "$wacs.saved" $wacs -Force

	Write-Host "== Uninstall"
	Assert ((Invoke-Setup "uninstall" -File (Join-Path $program "unins000.exe")) -eq 0) "the removal succeeds"
	# The uninstaller continues in a copy of itself
	for ($i = 0; $i -lt 60 -and (Test-Path $uninstallKey); $i++) { Start-Sleep -Seconds 1 }
	Assert (-not (Test-Path $wacs)) "the program is removed"
	Assert (-not (Get-Service FastACMEReporter -ErrorAction SilentlyContinue)) "the reporter service is removed"
	Assert (@(Get-RenewalTask).Count -eq 0) "the scheduled task is removed"
	Assert ((Get-SystemPath) -eq $path.TrimEnd(';')) "the system PATH is restored"
	Assert (Test-Path (Join-Path $program "settings.json")) "settings are kept after the removal"
	Remove-Item $program -Recurse -Force
} finally {
	Stop-Process $server -Force
}
