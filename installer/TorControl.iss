; TorControl installer (Inno Setup 6.3 or newer).
;
; Builds the per-machine Setup executable that installs TorControl and its bundled runtime
; (Tor, Psiphon, Mihomo, licenses) into {autopf}\TorControl, creates Start Menu and optional
; desktop shortcuts, registers an uninstaller, and can relaunch the app after a silent update
; when passed /RELAUNCH=1.
;
; Compile with:
;   ISCC.exe /DMyAppVersion=0.2.0 installer\TorControl.iss
; or simply run scripts\package.ps1, which builds the app first and passes the version from
; Cargo.toml.

#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
#endif

#define MyAppName "TorControl"
#define MyAppPublisher "hamicod"
#define MyAppURL "https://github.com/hamicod/TorControl"
#define MyAppExeName "tor-control.exe"

[Setup]
; Keep this AppId stable across releases so upgrades replace the previous installation.
AppId={{B7C3E0A2-6D4F-4E5B-9D0D-3F1B2C7A9E41}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoDescription={#MyAppName} Setup
VersionInfoCompany={#MyAppPublisher}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\TorControl
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
DisableWelcomePage=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Per-machine installation: the wizard elevates via UAC and installs under Program Files.
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=TorControl-Setup-{#MyAppVersion}
SetupIconFile=..\assets\app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
LicenseFile=..\LICENSE
CloseApplications=yes
RestartApplications=no
RestartIfNeededByRun=no
SetupLogging=yes
MinVersion=10.0

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\mihomo.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\tor\*"; DestDir: "{app}\tor"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\target\release\psiphon\*"; DestDir: "{app}\psiphon"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\target\release\licenses\*"; DestDir: "{app}\licenses"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\target\release\README-PORTABLE.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\target\release\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Comment: "TorControl - Tor tunnel with Psiphon and a fail-closed kill switch"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon; Comment: "TorControl - Tor tunnel with Psiphon and a fail-closed kill switch"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent
; Used by the built-in updater: the helper starts Setup silently with /RELAUNCH=1 after the old
; version has exited, and this entry starts the freshly installed version again.
Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Flags: nowait; Check: WantsRelaunch

[Code]
function WantsRelaunch(): Boolean;
begin
  Result := ExpandConstant('{param:RELAUNCH|0}') = '1';
end;
