; Persona — установщик для Windows x64 (Inno Setup 6).
;
; ВАЖНО: файл хранится в UTF-8 С BOM. Без BOM Inno Setup 6 читает его в кодировке ANSI,
; и кириллица в мастере установки и ярлыках превращается в «кракозябры».
;
; Сборка (обычно её запускает build.ps1, шаг 7, после dotnet publish):
;   ISCC.exe /DAppVersion=2.0.0 installer\Persona.iss   ->   dist\Persona-Setup.exe
; Нужны: publish\Persona.exe (dotnet publish), vendor\persona-hook64.dll (MSVC, build.ps1), assets\Persona.ico.
; Пути ниже указаны относительно папки этого файла (installer\).
;
; Что делает установщик (одно окно UAC на всё):
;   - C:\Program Files\Persona: Persona.exe, persona-hook64.dll;
;   - ярлыки в меню «Пуск» (и на рабочем столе — по галочке), автозапуск — по галочке;
;   - Persona.exe --install-guard --force: сторож Брандмауэра Windows (PersonaGuard.exe + задача Persona\Guard);
;   - обновление поверх: тот же AppId, перед заменой файлов Persona.exe --stop-all закрывает окно Persona и профили.
; Удаление («Параметры Windows» -> «Приложения»): --cleanup-for-uninstall, --uninstall-guard, затем файлы;
; данные профилей (%LOCALAPPDATA%\Persona) удаляются только если пользователь ответит «Да».

#ifndef AppVersion
  #define AppVersion "2.0.0"
#endif

; x64os (ArchitecturesAllowed / ArchitecturesInstallIn64BitMode): сразу отклоняем ARM64, т.к. persona-hook64.dll поддерживает только AMD64
#if Ver < EncodeVer(6, 3, 0)
  #error Нужен Inno Setup 6.3 или новее: winget install JRSoftware.InnoSetup
#endif

[Setup]
; Постоянный AppId: по нему Windows и Inno Setup узнают прежнюю установку и обновляют её на месте.
; «{{» — экранированная «{» (закрывающую скобку экранировать не нужно); итоговый AppId — {7E8A5B2C-…-6C3D8E0F5B41},
; ключ удаления — ...\Uninstall\{7E8A5B2C-4F91-4D3E-9A12-6C3D8E0F5B41}_is1 (тот же GUID — в UninstallKey в [Code]).
AppId={{7E8A5B2C-4F91-4D3E-9A12-6C3D8E0F5B41}
AppName=Persona
AppVersion={#AppVersion}
AppVerName=Persona {#AppVersion}
AppPublisher=Persona
DefaultDirName={autopf}\Persona
DefaultGroupName=Persona
DisableProgramGroupPage=yes
AllowNoIcons=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
; Windows 10 1903+
MinVersion=10.0.18362
OutputDir=..\dist
OutputBaseFilename=Persona-Setup
SetupIconFile=..\assets\Persona.ico
UninstallDisplayIcon={app}\Persona.exe
UninstallDisplayName=Persona
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
SetupLogging=yes
; Автозапуск пишется в HKCU установившего пользователя — это намеренно (как и кнопка автозапуска в самой Persona)
UsedUserAreasWarning=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
; Английские сообщения в Inno Setup 6 — это Default.isl (файла Languages\English.isl в поставке нет)
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
russian.GroupExtra=Дополнительно:
english.GroupExtra=Additional:
russian.TaskAutostart=Запускать Persona свёрнутой при входе в Windows
english.TaskAutostart=Start Persona minimized when signing in to Windows
russian.TaskGuard=Настроить защиту Брандмауэра Windows (рекомендуется)
english.TaskGuard=Set up Windows Firewall protection (recommended)
russian.GuardStatus=Настройка защиты Брандмауэра Windows…
english.GuardStatus=Setting up Windows Firewall protection…
russian.UninstallShortcut=Удалить Persona
english.UninstallShortcut=Uninstall Persona
russian.DeleteUserData=Удалить также все профили, настройки и изолированные данные приложений Persona в %1?
english.DeleteUserData=Also delete all Persona profiles, settings and isolated app data in %1?

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "{cm:TaskAutostart}"; GroupDescription: "{cm:GroupExtra}"; Flags: unchecked dontinheritcheck
Name: "installguard"; Description: "{cm:TaskGuard}"; GroupDescription: "{cm:GroupExtra}"

[Files]
Source: "..\publish\Persona.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\vendor\persona-hook64.dll"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Persona"; Filename: "{app}\Persona.exe"
Name: "{group}\{cm:UninstallShortcut}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Persona"; Filename: "{app}\Persona.exe"; Tasks: desktopicon

[Registry]
; Тот же формат, что пишет AutoStart.SetEnabled в самой Persona: "…\Persona.exe" --minimized
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Persona"; ValueData: """{app}\Persona.exe"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; --force: всегда ставит вшитый в новый Persona.exe persona-guard.exe, даже если старый сторож «жив»
Filename: "{app}\Persona.exe"; Parameters: "--install-guard --force"; StatusMsg: "{cm:GuardStatus}"; Flags: runhidden waituntilterminated; Tasks: installguard
; postinstall-запуск идёт от имени исходного пользователя (не администратора) — так Inno Setup делает по умолчанию
Filename: "{app}\Persona.exe"; Description: "{cm:LaunchProgram,Persona}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Выполняется ДО удаления файлов из [Files], в порядке записи: сначала остановить профили и убрать их следы,
; потом снять сторожа (задача Persona\Guard, правила брандмауэра, PersonaGuard.exe).
Filename: "{app}\Persona.exe"; Parameters: "--cleanup-for-uninstall"; RunOnceId: "PersonaCleanup"; Flags: runhidden waituntilterminated
Filename: "{app}\Persona.exe"; Parameters: "--uninstall-guard"; RunOnceId: "PersonaUninstallGuard"; Flags: runhidden waituntilterminated

[Code]
const
  { Тот же GUID, что в AppId (Inno Setup добавляет к нему «_is1») }
  UninstallKey = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{7E8A5B2C-4F91-4D3E-9A12-6C3D8E0F5B41}_is1';
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';

{ Папка прежней установки из ключа удаления (Inno Setup пишет «Inno Setup: App Path» без завершающей «\»). }
function PreviousInstallDir(): String;
begin
  Result := '';
  if not RegQueryStringValue(HKLM, UninstallKey, 'Inno Setup: App Path', Result) then
    if not RegQueryStringValue(HKLM32, UninstallKey, 'Inno Setup: App Path', Result) then
      Result := '';
end;

{ --stop-all понимает только Persona 2.x. Старый Persona.exe открыл бы на нём окно, и установщик ждал бы его вечно,
  поэтому сначала смотрим версию файла (если ресурса версии нет — достаточно, что это наша прежняя установка). }
function SupportsStopAll(const Exe: String): Boolean;
var
  VersionMS, VersionLS: Cardinal;
begin
  Result := False;
  if not FileExists(Exe) then
    Exit;
  if GetVersionNumbers(Exe, VersionMS, VersionLS) then
    Result := (VersionMS shr 16) >= 2
  else
    Result := RegKeyExists(HKLM, UninstallKey);
end;

{ Мягко закрывает окно Persona, приложения профилей и всё, что держит persona-hook64.dll. }
procedure StopRunningPersona(const Exe: String);
var
  ResultCode: Integer;
begin
  Log('Persona: --stop-all перед заменой файлов: ' + Exe);
  { От имени пользователя, запустившего установку: его окно Persona и его профили
    (при входе администратора через «чужой» UAC это другой пользователь, чем у самого установщика). }
  if ExecAsOriginalUser(Exe, '--stop-all', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Log(Format('--stop-all (исходный пользователь): код %d', [ResultCode]))
  else
    Log('--stop-all (исходный пользователь) не запустился: ' + SysErrorMessage(ResultCode));
  { С правами установщика (администратор): то, что запущено от его имени. }
  if Exec(Exe, '--stop-all', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Log(Format('--stop-all (администратор): код %d', [ResultCode]))
  else
    Log('--stop-all (администратор) не запустился: ' + SysErrorMessage(ResultCode));
end;

{ Перед копированием файлов (в т.ч. при обновлении поверх): остановить запущенную Persona.
  Всегда возвращает '' — установка продолжается, даже если ничего не было запущено или остановка не удалась
  (тогда занятые файлы подхватит CloseApplications=yes). }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Exe, PrevDir: String;
begin
  Result := '';
  Exe := ExpandConstant('{app}\Persona.exe');
  if not SupportsStopAll(Exe) then
  begin
    Exe := '';
    PrevDir := PreviousInstallDir();
    if (PrevDir <> '') and SupportsStopAll(AddBackslash(PrevDir) + 'Persona.exe') then
      Exe := AddBackslash(PrevDir) + 'Persona.exe';
  end;
  if Exe <> '' then
  begin
    StopRunningPersona(Exe);
    Sleep(500);
  end;
end;

// Автозапуск, включённый кнопкой в самой Persona (не галочкой установщика), тоже указывает на Persona.exe
// в папке установки: убираем его, чтобы после удаления Windows не пыталась запускать несуществующий файл.
procedure RemoveStaleAutostart();
var
  Value: String;
begin
  if RegQueryStringValue(HKCU, RunKey, 'Persona', Value) then
    if Pos(Lowercase(ExpandConstant('{app}\Persona.exe')), Lowercase(Value)) > 0 then
      RegDeleteValue(HKCU, RunKey, 'Persona');
end;

var
  DeleteUserDataConfirmed: Boolean;

function InitializeUninstall(): Boolean;
begin
  DeleteUserDataConfirmed := False;
  Result := True;
end;

procedure CleanupCngKeysOnUninstall();
var
  Exe: String;
  ResultCode: Integer;
begin
  Exe := ExpandConstant('{app}\Persona.exe');
  if not FileExists(Exe) then
    Exit;
  StopRunningPersona(Exe);
  Sleep(300);
  if ExecAsOriginalUser(Exe, '--cleanup-cng-all', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Log(Format('--cleanup-cng-all (исходный пользователь): код %d', [ResultCode]))
  else
    Log('--cleanup-cng-all (исходный пользователь) не запустился: ' + SysErrorMessage(ResultCode));
  if Exec(Exe, '--cleanup-cng-all', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Log(Format('--cleanup-cng-all (администратор): код %d', [ResultCode]))
  else
    Log('--cleanup-cng-all (администратор) не запустился: ' + SysErrorMessage(ResultCode));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  UserData: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    DeleteUserDataConfirmed := False;
    UserData := ExpandConstant('{localappdata}\Persona');
    if (not UninstallSilent()) and DirExists(UserData) then
    begin
      if MsgBox(FmtMessage(CustomMessage('DeleteUserData'), [UserData]), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DeleteUserDataConfirmed := True;
        CleanupCngKeysOnUninstall();
      end;
    end;
    Exit;
  end;

  if CurUninstallStep <> usPostUninstall then
    Exit;

  RemoveStaleAutostart();

  { C:\ProgramData\Persona: журнал и пульс сторожа брандмауэра (сам сторож уже снят --uninstall-guard). }
  DelTree(ExpandConstant('{commonappdata}\Persona'), True, True, True);

  { %LOCALAPPDATA%\Persona: профили, настройки, изолированные копии приложений. }
  UserData := ExpandConstant('{localappdata}\Persona');
  if DeleteUserDataConfirmed and DirExists(UserData) then
    DelTree(UserData, True, True, True);
end;
