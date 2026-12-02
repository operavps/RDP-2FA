@echo off
setlocal EnableExtensions
set "ROOT=%~dp0..\.."
set "CP=%~dp0"
set "OUT=%ROOT%\dist\native"

where cl.exe >nul 2>nul
if errorlevel 1 (
  echo Run this script from a Visual Studio 2022 x64 Developer Command Prompt. 1>&2
  exit /b 1
)

if not exist "%OUT%" mkdir "%OUT%"
if not exist "%CP%build" mkdir "%CP%build"

pushd "%CP%build"
cl.exe /nologo /c /EHsc /std:c++17 /O2 /MD /GS /guard:cf /W4 /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /D_CRT_SECURE_NO_WARNINGS /D_WIN32_WINNT=0x0601 /DWINVER=0x0601 /I.. ..\CSampleCredential.cpp ..\CSampleProvider.cpp ..\CredentialProviderFilter.cpp ..\Dll.cpp ..\guid.cpp ..\helpers.cpp ..\rdp_auth.cpp ..\session.cpp
if errorlevel 1 goto :fail

rc.exe /nologo /I .. /fo resources.res ..\resources.rc
if errorlevel 1 goto :fail

link.exe /nologo /DLL /MACHINE:X64 /GUARD:CF /DEF:..\samplev2credentialprovider.def /OUT:"%OUT%\RDP-2FA-Provider.dll" CSampleCredential.obj CSampleProvider.obj CredentialProviderFilter.obj Dll.obj guid.obj helpers.obj rdp_auth.obj session.obj resources.res Credui.lib Shlwapi.lib Secur32.lib Wtsapi32.lib Ws2_32.lib Advapi32.lib Ole32.lib User32.lib
if errorlevel 1 goto :fail

popd
exit /b 0

:fail
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
