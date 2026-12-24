; Inno Setup 6 script for the FastACME Windows installer.
; build/04-create-installers.ps1 passes the version, the architecture, the program files and the plugin list.

#define AppName "FastACME"
#define AppGuid "{E4D2B6C8-93A1-4F57-8C0E-2B7A61F5D309}"
#define ReporterName "FastACMEReporter"
#define Repository "https://github.com/michaelf-coding/FastACME"

#ifndef AppVersion
  #error Define AppVersion, for example /DAppVersion=2.10.0
#endif
#ifndef FileVersion
  #error Define FileVersion, for example /DFileVersion=2.10.0.0
#endif
#ifndef Architecture
  #error Define Architecture as x64 or arm64
#endif
#ifndef SourceDir
  #error Define SourceDir as the folder with the program files
#endif
#ifndef Plugins
  #error Define Plugins as the generated plugin list
#endif
#ifndef OutputDir
  #define OutputDir "."
#endif

[Setup]
AppId={{#AppGuid}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=FastACME
AppPublisherURL={#Repository}
AppSupportURL={#Repository}/issues
AppUpdatesURL={#Repository}/releases
VersionInfoVersion={#FileVersion}
VersionInfoProductTextVersion={#AppVersion}
DefaultDirName={autopf}\FastACME
DisableProgramGroupPage=yes
PrivilegesRequired=admin
#if Architecture == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
MinVersion=10.0.14393
WizardStyle=modern
SetupIconFile=..\..\src\main\icon.ico
UninstallDisplayIcon={app}\wacs.exe
UninstallDisplayName={#AppName}
OutputDir={#OutputDir}
OutputBaseFilename=FastACME.v{#AppVersion}.win-{#Architecture}-setup
Compression=lzma2/max
SolidCompression=yes
ChangesEnvironment=yes
CloseApplications=no
SetupLogging=yes
#ifdef SignedUninstallerDir
SignedUninstaller=yes
SignedUninstallerDir={#SignedUninstallerDir}
#endif

[Messages]
SelectComponentsLabel2=Select the plugins to install. FastACME already includes HTTP, FTP, WebDAV, TLS-ALPN, acme-dns and script validation. You can run Setup again later to add plugins.
FinishedLabel=Setup has installed [name]. Run wacs from an elevated prompt to create your first certificate.
FinishedLabelNoIcons=Setup has installed [name]. Run wacs from an elevated prompt to create your first certificate.

[Types]
Name: "custom"; Description: "Custom"; Flags: iscustom

[Tasks]
Name: "path"; Description: "Add FastACME to the system PATH, so that wacs runs from any prompt"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\wacs.exe"; WorkingDir: "{app}"

[Run]
Filename: "{app}\wacs.exe"; Description: "Start FastACME"; Flags: postinstall nowait skipifsilent unchecked runascurrentuser

[UninstallDelete]
Type: files; Name: "{app}\*.fastacme-old"
Type: dirifempty; Name: "{app}"

[Code]
const
  ReporterKey = 'SYSTEM\CurrentControlSet\Services\{#ReporterName}';
  EnvironmentKey = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{#AppGuid}_is1';

var
  RestartReporter: Boolean;

// Installed plugins must have the version of the program, so Setup updates them even when they are not selected.
function PluginInstalled(const Library: String): Boolean;
begin
  Result := FileExists(AddBackslash(WizardDirValue) + Library);
end;

function PluginWanted(const Component, Library: String): Boolean;
begin
  Result := WizardIsComponentSelected(Component) or PluginInstalled(Library);
end;

// Runs a program without a window, writes its output to the setup log and returns its exit code.
function RunTool(const Filename, Parameters: String): Integer;
begin
  Log('Running ' + Filename + ' ' + Parameters);
  if not ExecAndLogOutput(Filename, Parameters, '', SW_HIDE, ewWaitUntilTerminated, Result, nil) then
    Result := -1;
  Log('Exit code ' + IntToStr(Result));
end;

function System32(const Name: String): String;
begin
  Result := ExpandConstant('{sys}\') + Name;
end;

function Contains(const Parent, Folder: String): Boolean;
begin
  Result := Pos(Uppercase(AddBackslash(Parent)), Uppercase(AddBackslash(Folder))) = 1;
end;

// Windows protects Program Files. Anywhere else a new folder inherits the access of its drive, so Setup
// limits it to administrators before it copies files. Returns an error message or nothing.
function ProtectFolder(const Folder: String): String;
var
  Installed, Icacls: String;
begin
  Result := '';
  if Contains(ExpandConstant('{commonpf64}'), Folder) or Contains(ExpandConstant('{commonpf32}'), Folder) then
    Exit;
  if RegQueryStringValue(HKLM, UninstallKey, 'Inno Setup: App Path', Installed) and
     (CompareText(AddBackslash(Installed), AddBackslash(Folder)) = 0) then
    Exit;
  if DirExists(Folder) and not RemoveDir(Folder) then
  begin
    Result := 'The folder ' + Folder + ' is not empty. Choose a new folder or one inside ' +
      ExpandConstant('{commonpf64}') + '.';
    Exit;
  end;
  Icacls := System32('icacls.exe');
  if not ForceDirectories(ExtractFileDir(Folder)) or not CreateDir(Folder) or
     (RunTool(Icacls, '"' + Folder + '" /setowner *S-1-5-32-544') <> 0) or
     (RunTool(Icacls, '"' + Folder + '" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F ' +
       '*S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX') <> 0) then
    Result := 'Setup could not limit the folder ' + Folder + ' to administrators. Choose a folder inside ' +
      ExpandConstant('{commonpf64}') + '.';
end;

// True when the reporter service of this installation exists. Another copy of FastACME may own the service.
function OwnsReporter(const Folder: String): Boolean;
var
  ImagePath: String;
begin
  Result := RegQueryStringValue(HKLM, ReporterKey, 'ImagePath', ImagePath) and
    (Pos(Uppercase('"' + AddBackslash(Folder) + 'wacs.exe"'), Uppercase(ImagePath)) = 1);
end;

// Windows refuses write access to a program that is running.
function InUse(const Filename: String): Boolean;
var
  Stream: TFileStream;
begin
  Result := False;
  if not FileExists(Filename) then
    Exit;
  try
    Stream := TFileStream.Create(Filename, fmOpenReadWrite or fmShareExclusive);
    Stream.Free;
  except
    Result := True;
  end;
end;

procedure StartReporter;
begin
  if RestartReporter then
  begin
    RestartReporter := False;
    if RunTool(System32('net.exe'), 'start {#ReporterName}') <> 0 then
      SuppressibleMsgBox('The reporter service did not start. Check it with wacs --collector status.', mbError, MB_OK, IDOK);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Folder, Client: String;
  Installed, Current: Int64;
begin
  Folder := RemoveBackslashUnlessRoot(ExpandFileName(WizardDirValue));
  Client := AddBackslash(Folder) + 'wacs.exe';
  if FileExists(AddBackslash(Folder) + 'update-in-progress.json') then
  begin
    Result := 'An earlier update was interrupted. Run wacs as administrator to finish it, then start Setup again.';
    Exit;
  end;
  // FastACME can update itself, so the program can be newer than the version that Windows lists.
  if GetPackedVersion(Client, Installed) and StrToVersion('{#FileVersion}', Current) and
     (ComparePackedVersion(Installed, Current) > 0) then
  begin
    Result := 'A newer version of {#AppName} is installed in ' + Folder + '. Use wacs --rollback to return to the previous version.';
    Exit;
  end;
  Result := ProtectFolder(Folder);
  if Result <> '' then
    Exit;
  // The service process runs only while the service does. "net stop" fails when it was not running.
  if OwnsReporter(Folder) then
    RestartReporter := RunTool(System32('net.exe'), 'stop {#ReporterName}') = 0;
  if InUse(Client) then
  begin
    Result := '{#AppName} is running. Close it or wait until its renewals are complete, then start Setup again.';
    StartReporter;
  end;
end;

function InPath(const Path, Folder: String): Boolean;
begin
  Result := Pos(';' + Uppercase(Folder) + ';', ';' + Uppercase(Path) + ';') > 0;
end;

procedure AddToPath(const Folder: String);
var
  Path: String;
begin
  // Never write the variable when its current value cannot be read.
  if not RegQueryStringValue(HKLM, EnvironmentKey, 'Path', Path) or InPath(Path, Folder) then
    Exit;
  if (Path <> '') and (Path[Length(Path)] <> ';') then
    Path := Path + ';';
  if not RegWriteExpandStringValue(HKLM, EnvironmentKey, 'Path', Path + Folder) then
    Log('The system PATH could not be changed.');
end;

procedure RemoveFromPath(const Folder: String);
var
  Path: String;
  Start: Integer;
begin
  if not RegQueryStringValue(HKLM, EnvironmentKey, 'Path', Path) or not InPath(Path, Folder) then
    Exit;
  Path := ';' + Path + ';';
  Start := Pos(';' + Uppercase(Folder) + ';', Uppercase(Path));
  Delete(Path, Start, Length(Folder) + 1);
  Path := Copy(Path, 2, Length(Path) - 2);
  RegWriteExpandStringValue(HKLM, EnvironmentKey, 'Path', Path);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep <> ssPostInstall then
    Exit;
  if WizardIsTaskSelected('path') then
    AddToPath(ExpandConstant('{app}'));
  // The new version can need a different service configuration.
  if OwnsReporter(ExpandConstant('{app}')) then
    RunTool(ExpandConstant('{app}\wacs.exe'), '--collector refresh');
  StartReporter;
end;

// The service also has to run again when the installation was cancelled or failed.
procedure DeinitializeSetup;
begin
  StartReporter;
end;

// Removes the scheduled renewals that start this copy of the program.
procedure RemoveScheduledTasks(const Client: String);
var
  Quoted: String;
begin
  Quoted := Client;
  StringChangeEx(Quoted, '''', '''''', True);
  RunTool(System32('WindowsPowerShell\v1.0\powershell.exe'), '-NoProfile -NonInteractive -Command "Get-ScheduledTask | ' +
    'Where-Object { $_.Actions | Where-Object { $_.Execute -and $_.Execute.Trim([char]34) -eq ''' + Quoted + ''' } } | ' +
    'Unregister-ScheduledTask -Confirm:$false"');
end;

function InitializeUninstall: Boolean;
begin
  // Windows and package managers remove programs with /SILENT, which does not suppress message boxes.
  Result := UninstallSilent or (SuppressibleMsgBox('Scheduled renewals stop when {#AppName} is removed. Certificates, settings and ' +
    'renewals are kept. Continue?', mbConfirmation, MB_YESNO, IDYES) = IDYES);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Client: String;
begin
  if CurUninstallStep <> usUninstall then
    Exit;
  Client := ExpandConstant('{app}\wacs.exe');
  if OwnsReporter(ExpandConstant('{app}')) then
    RunTool(Client, '--collector uninstall');
  RemoveScheduledTasks(Client);
  RemoveFromPath(ExpandConstant('{app}'));
end;

#include Plugins
