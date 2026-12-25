[Setup]
AppId=GuoyuanSen.TraceLens
AppName=TraceLens
AppVerName=TraceLens · 威胁透镜 {#ReleaseVersion}
SetupIconFile=..\build\TraceLens.ico
AppVersion={#ReleaseVersion}
AppPublisher=GuoyuanSen
AppPublisherURL=https://github.com/GuoyuanSen/tracelens-tdp
DefaultDirName={localappdata}\Programs\TraceLens
DefaultGroupName=TraceLens
OutputDir=..\installers
OutputBaseFilename=TraceLens-Windows-x64-v{#ReleaseVersion}-Setup
UninstallDisplayIcon={app}\TraceLens.exe
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=yes
RestartApplications=no

[Files]
Source: "..\dist\TraceLens\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Icons]
Name: "{userprograms}\TraceLens"; Filename: "{app}\TraceLens.exe"
Name: "{userdesktop}\TraceLens"; Filename: "{app}\TraceLens.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\TraceLens.exe"; Description: "{cm:LaunchProgram,TraceLens}"; Flags: nowait postinstall skipifsilent
