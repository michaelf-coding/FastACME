$ErrorActionPreference = 'Stop'

$parameters = Get-PackageParameters
$arguments = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-')
if ($parameters['Components']) { $arguments += "/COMPONENTS=`"$($parameters['Components'])`"" }
if ($parameters['NoPath']) { $arguments += '/MERGETASKS="!path"' }

$package = @{
  PackageName    = $env:ChocolateyPackageName
  FileType       = 'exe'
  Url64bit       = '$url$'
  Checksum64     = '$sha256$'
  ChecksumType64 = 'sha256'
  SilentArgs     = $arguments -join ' '
  ValidExitCodes = @(0)
  SoftwareName   = 'FastACME'
}
Install-ChocolateyPackage @package
