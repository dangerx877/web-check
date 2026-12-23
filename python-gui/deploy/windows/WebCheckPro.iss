; WebCheck Pro - native Windows Setup.exe (Inno Setup 6.3+) for the PyInstaller one-folder build.
;
;   python deploy\pyinstaller\build.py                 -> dist\WebCheckPro\ (WebCheckPro.exe + webcheck-pro.exe)
;   iscc /DAppVersion=3.0.0 deploy\windows\WebCheckPro.iss  -> dist\WebCheckPro-3.0.0-Setup.exe
;
; * Per-user install, no administrator rights: PrivilegesRequired=lowest, {autopf} = %LOCALAPPDATA%\Programs.
; * Install / upgrade: run Setup.exe. Repair: run the same (or a newer) Setup.exe again - Inno Setup re-copies
;   every file into the existing folder (UsePreviousAppDir) and [InstallDelete] drops stale bundle files first.
; * Uninstall: Settings > Apps > WebCheck Pro, or Start Menu > WebCheck Pro > Uninstall. User data in
;   %LOCALAPPDATA%\WebCheckPro\webcheck-pro is KEPT unless you answer "Yes" to the question at the end
;   (silent uninstall keeps it; "unins000.exe /SILENT /PURGEDATA" deletes it).
; Python-based alternative with a Repair checker: python-gui\setup_gui.py (docs\INSTALLER.md).

#ifndef AppVersion
  #define AppVersion "3.0.0"
#endif
#ifndef SourceBuild
  #define SourceBuild "..\..\dist\WebCheckPro"
#endif
#define AppName "WebCheck Pro"
#define AppExe "WebCheckPro.exe"
#define CliExe "webcheck-pro.exe"

[Setup]
AppId={{6E1B2C5A-3F4D-4C1E-9A7B-0D2E5F8A9C31}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=WebCheck Pro contributors
AppPublisherURL=https://github.com/Lissy93/web-check
AppSupportURL=https://github.com/Lissy93/web-check/tree/master/python-gui/docs
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\WebCheckPro
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
UsePreviousAppDir=yes
PrivilegesRequired=lowest
OutputDir=..\..\dist
OutputBaseFilename=WebCheckPro-{#AppVersion}-Setup
SetupIconFile=..\pyinstaller\webcheck_pro.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
LicenseFile=..\..\..\LICENSE
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
CloseApplications=yes
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[InstallDelete]
; upgrades / repairs: remove the previous bundle's support files so no stale modules remain
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "{#SourceBuild}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{userdocs}"; Comment: "Research, website analysis and defensive security"
Name: "{group}\{#AppName} command line"; Filename: "{cmd}"; Parameters: "/k ""{app}\{#CliExe}"" --help"; WorkingDir: "{userdocs}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{userdocs}"; Tasks: desktopicon

[Run]
; config, master key and database (idempotent; an existing installation is migrated instead)
Filename: "{app}\{#CliExe}"; Parameters: "init --no-admin"; Flags: runhidden waituntilterminated; StatusMsg: "Initialising configuration and database..."
Filename: "{app}\{#CliExe}"; Parameters: "migrate"; Flags: runhidden waituntilterminated; StatusMsg: "Applying database migrations..."
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}\_internal"
Type: dirifempty; Name: "{app}"

[Code]
function DataDir(): String;
begin
  Result := ExpandConstant('{localappdata}\WebCheckPro\webcheck-pro');
end;

function HasParam(const Name: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), Name) = 0 then
    begin
      Result := True;
      Exit;
    end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Dir: String;
  Purge: Boolean;
begin
  if CurUninstallStep <> usPostUninstall then
    Exit;
  if GetEnv('WCP_HOME') <> '' then
  begin
    if not UninstallSilent then
      MsgBox('Your WebCheck Pro data is in WCP_HOME (' + GetEnv('WCP_HOME') + ') and was kept.', mbInformation, MB_OK);
    Exit;
  end;
  Dir := DataDir();
  if not DirExists(Dir) then
    Exit;
  Purge := HasParam('/PURGEDATA');
  if (not Purge) and (not UninstallSilent) then
    Purge := MsgBox('Also delete your WebCheck Pro data (configuration, master key, database, backups, logs)?' + #13#10#13#10 +
                    Dir + #13#10#13#10 +
                    'Choose No to keep it (recommended): a later installation uses it again.',
                    mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
  if Purge then
  begin
    if DelTree(Dir, True, True, True) then
      RemoveDir(ExpandConstant('{localappdata}\WebCheckPro'))
    else
      MsgBox('Some files in ' + Dir + ' could not be deleted (in use?). Delete the folder yourself.', mbError, MB_OK);
  end;
end;
