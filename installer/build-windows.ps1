$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
    $go = Get-Command go.exe -ErrorAction Stop
    $dotnet = Get-Command dotnet.exe -ErrorAction Stop
    $makensis = Get-Command makensis.exe -ErrorAction Stop

    $vsDevCmd = $env:RDP2FA_VS_DEV_CMD
    if (-not $vsDevCmd) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (Test-Path $vswhere) {
            $vsRoot = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
            if ($vsRoot) { $vsDevCmd = Join-Path $vsRoot 'Common7\Tools\VsDevCmd.bat' }
        }
    }
    if (-not $vsDevCmd -or -not (Test-Path $vsDevCmd)) {
        throw 'Visual Studio 2022 x64 C++ build tools are required.'
    }

    New-Item -ItemType Directory -Force dist\windows, dist\app, dist\native | Out-Null

    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    & $go.Source build -trimpath -ldflags '-s -w' -o dist\windows\RDP-2FA-Core.exe .\cmd\core
    & $go.Source build -trimpath -ldflags '-s -w' -o dist\windows\RDP-2FA-Service.exe .\cmd\service
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED

    & $dotnet.Source publish .\desktop\RDP-2FA.csproj -c Release -o dist\app

    $nativeBuild = 'call "' + $vsDevCmd + '" -arch=amd64 -host_arch=amd64 && call "' + (Join-Path $root 'native\credentialprovider\build.cmd') + '"'
    & $env:ComSpec /d /s /c $nativeBuild
    if ($LASTEXITCODE -ne 0) { throw "Native credential provider build failed with exit code $LASTEXITCODE." }

    & $makensis.Source "/DOUTPUT_FILE=$(Join-Path $root 'dist\RDP-2FA-Setup.exe')" `
        "/DICON_FILE=$(Join-Path $root 'desktop\Assets\rdp2fa.ico')" `
        "/DAPP_FILE=$(Join-Path $root 'dist\app\RDP-2FA.exe')" `
        "/DAPP_CONFIG_FILE=$(Join-Path $root 'dist\app\RDP-2FA.exe.config')" `
        "/DCORE_FILE=$(Join-Path $root 'dist\windows\RDP-2FA-Core.exe')" `
        "/DSERVICE_FILE=$(Join-Path $root 'dist\windows\RDP-2FA-Service.exe')" `
        "/DPROVIDER_DLL=$(Join-Path $root 'dist\native\RDP-2FA-Provider.dll')" `
        (Join-Path $root 'installer\RDP-2FA-Setup.nsi')

    if (-not (Test-Path dist\RDP-2FA-Setup.exe)) {
        throw 'NSIS did not produce the setup executable.'
    }
    Write-Host "Created $root\dist\RDP-2FA-Setup.exe"
}
finally {
    Pop-Location
}
