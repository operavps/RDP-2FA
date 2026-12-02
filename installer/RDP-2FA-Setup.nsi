Unicode true
ManifestDPIAware true
Name "RDP-2FA"
OutFile "${OUTPUT_FILE}"
InstallDir "$PROGRAMFILES64\RDP-2FA"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUnInstDetails show

!define MUI_ICON "${ICON_FILE}"
!define MUI_UNICON "${ICON_FILE}"
!include "MUI2.nsh"
!include "x64.nsh"

!define PRODUCT_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\RDP2FA"
!define PRODUCT_VERSION "0.6.0"
!define PROVIDER_CLSID "{46239248-3004-4651-84AA-2D90C9B6B5AD}"
!define FILTER_CLSID "{7EB85BF1-D2DF-4CC9-B355-436BEEBA689E}"
!define CP_REG "Software\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\${PROVIDER_CLSID}"
!define FILTER_REG "Software\Microsoft\Windows\CurrentVersion\Authentication\Credential Provider Filters\${FILTER_CLSID}"
!define CLSID_REG "Software\Classes\CLSID"
!define SERVICE_NAME "2FA-RDP-Service"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\RDP-2FA.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Manage this account's authenticator"
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "RDP-2FA requires 64-bit Windows Server."
    Abort
  ${EndIf}
  SetRegView 64
  ReadRegDWORD $0 HKLM "SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full" "Release"
  StrCmp $0 "" dotnet_missing
  IntCmp $0 528040 dotnet_ready dotnet_missing dotnet_ready
dotnet_missing:
  MessageBox MB_ICONSTOP|MB_YESNO ".NET Framework 4.8 or newer is required. Install it from Microsoft's official download page, then run this installer again. Open the download page now?" IDNO dotnet_abort
  ExecShell "open" "https://dotnet.microsoft.com/download/dotnet-framework/net48"
dotnet_abort:
  Abort
dotnet_ready:
FunctionEnd

Section "RDP and console two-factor sign-in" SEC_APP
  SectionIn RO
  SetRegView 64
  SetShellVarContext all

  ; Stop the previous service before replacing its executable. Windows keeps
  ; a running service image locked, so extracting files first can silently
  ; leave an older service binary installed during upgrades.
  ExecWait '"$SYSDIR\sc.exe" stop ${SERVICE_NAME}' $0
  Sleep 5000
  SetOutPath "$INSTDIR"
  File "${APP_FILE}"
  File "${APP_CONFIG_FILE}"
  File "${CORE_FILE}"
  File "${SERVICE_FILE}"
  File "${PROVIDER_DLL}"

  ; Password-only RDP outcomes are collected from Windows Security events.
  ; Leave this machine-wide audit policy enabled after uninstall.
  ExecWait '"$SYSDIR\auditpol.exe" /set /subcategory:{0CCE9215-69AE-11D9-BED3-505054503030} /success:enable /failure:enable' $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "Windows Logon auditing could not be enabled. RDP-2FA will install, but password-only RDP events may not appear in Logs. Check Local or Group Policy audit settings."
  ${EndIf}

  ; Retire the previous service name, then install the stable RDP-2FA service.
  ExecWait '"$SYSDIR\sc.exe" stop OperaVPS2FA' $0
  ExecWait '"$SYSDIR\sc.exe" delete OperaVPS2FA' $0
  ExecWait '"$SYSDIR\sc.exe" delete ${SERVICE_NAME}' $0
  Sleep 1000
  ExecWait '"$SYSDIR\sc.exe" create ${SERVICE_NAME} binPath= "$INSTDIR\RDP-2FA-Service.exe" start= auto obj= LocalSystem DisplayName= "2FA-RDP-Service"' $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Could not create the 2FA-RDP-Service (error $0)."
    Abort
  ${EndIf}
  ExecWait '"$SYSDIR\sc.exe" description ${SERVICE_NAME} "Stores protected per-user authenticator settings and protects Windows sign-in."' $0
  ExecWait '"$SYSDIR\sc.exe" start ${SERVICE_NAME}' $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Could not start the 2FA-RDP-Service (error $0)."
    Abort
  ${EndIf}

  ; The CLSIDs remain stable for Windows credential-provider continuity.
  WriteRegStr HKLM "${CLSID_REG}\${PROVIDER_CLSID}" "" "RDP-2FA Credential Provider"
  WriteRegStr HKLM "${CLSID_REG}\${PROVIDER_CLSID}\InprocServer32" "" "$INSTDIR\RDP-2FA-Provider.dll"
  WriteRegStr HKLM "${CLSID_REG}\${PROVIDER_CLSID}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKLM "${CLSID_REG}\${FILTER_CLSID}" "" "RDP-2FA Credential Provider Filter"
  WriteRegStr HKLM "${CLSID_REG}\${FILTER_CLSID}\InprocServer32" "" "$INSTDIR\RDP-2FA-Provider.dll"
  WriteRegStr HKLM "${CLSID_REG}\${FILTER_CLSID}\InprocServer32" "ThreadingModel" "Apartment"
  WriteRegStr HKLM "${CP_REG}" "" "RDP-2FA"
  WriteRegStr HKLM "${FILTER_REG}" "" "RDP-2FA sign-in enforcement"

  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OperaVPS2FA"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "${PRODUCT_KEY}" "DisplayName" "RDP-2FA"
  WriteRegStr HKLM "${PRODUCT_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "${PRODUCT_KEY}" "Publisher" "RDP-2FA"
  WriteRegStr HKLM "${PRODUCT_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${PRODUCT_KEY}" "DisplayIcon" "$INSTDIR\RDP-2FA.exe,0"
  WriteRegStr HKLM "${PRODUCT_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "${PRODUCT_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${PRODUCT_KEY}" "NoRepair" 1

  CreateDirectory "$SMPROGRAMS\RDP-2FA"
  CreateShortcut "$SMPROGRAMS\RDP-2FA\Manage RDP-2FA.lnk" "$INSTDIR\RDP-2FA.exe"
  CreateShortcut "$SMPROGRAMS\RDP-2FA\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
  CreateShortcut "$DESKTOP\RDP-2FA.lnk" "$INSTDIR\RDP-2FA.exe"
  Delete "$SMPROGRAMS\OperaVPS 2FA\Manage 2FA.lnk"
  Delete "$SMPROGRAMS\OperaVPS 2FA\Uninstall.lnk"
  RMDir "$SMPROGRAMS\OperaVPS 2FA"
  Delete "$PROGRAMFILES64\OperaVPS\2FA\OperaVPS-2FA.exe"
  Delete "$PROGRAMFILES64\OperaVPS\2FA\OperaVPS-2FA-Core.exe"
  Delete "$PROGRAMFILES64\OperaVPS\2FA\OperaVPS-2FA-Service.exe"
  Delete "$PROGRAMFILES64\OperaVPS\2FA\OperaVPS-2FA-Provider.dll"
  Delete "$PROGRAMFILES64\OperaVPS\2FA\Uninstall.exe"
  RMDir "$PROGRAMFILES64\OperaVPS\2FA"
  RMDir "$PROGRAMFILES64\OperaVPS"
SectionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  ExecWait '"$SYSDIR\sc.exe" stop ${SERVICE_NAME}' $0
  Sleep 5000
  ExecWait '"$SYSDIR\sc.exe" delete ${SERVICE_NAME}' $0
  Sleep 1000
  DeleteRegKey HKLM "${CP_REG}"
  DeleteRegKey HKLM "${FILTER_REG}"
  DeleteRegKey HKLM "${CLSID_REG}\${PROVIDER_CLSID}"
  DeleteRegKey HKLM "${CLSID_REG}\${FILTER_CLSID}"
  DeleteRegKey HKLM "${PRODUCT_KEY}"
  Delete "$SMPROGRAMS\RDP-2FA\Manage RDP-2FA.lnk"
  Delete "$SMPROGRAMS\RDP-2FA\Uninstall.lnk"
  RMDir "$SMPROGRAMS\RDP-2FA"
  Delete "$DESKTOP\RDP-2FA.lnk"
  Delete "$INSTDIR\RDP-2FA.exe"
  Delete "$INSTDIR\RDP-2FA.exe.config"
  Delete "$INSTDIR\RDP-2FA-Core.exe"
  Delete "$INSTDIR\RDP-2FA-Service.exe"
  Delete "$INSTDIR\RDP-2FA-Provider.dll"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  ; Full uninstall resets enrollment for every account, including unmigrated legacy records.
  ReadEnvStr $9 "ProgramData"
  RMDir /r "$9\RDP-2FA\Data"
  RMDir /r "$9\RDP-2FA\Logs"
  RMDir "$9\RDP-2FA"
  RMDir /r "$9\OperaVPS\2FA"
  RMDir "$9\OperaVPS"
SectionEnd
