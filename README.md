# RDP-2FA

RDP-2FA adds time-based one-time passwords (TOTP) to Windows sign-in through a Windows Credential Provider and a background service. It includes a native Windows management app for enrollment, account recovery, security settings, and audit logs.

## Features

- RDP sign-in with credentials passed by the Remote Desktop client, plus a username/password fallback when the client does not pass credentials through.
- Optional per-account console sign-in protection.
- TOTP-compatible authenticator apps, including Google Authenticator, Duo Mobile, Microsoft Authenticator, and other standard TOTP apps.
- Recovery answers stored as salted hashes; enrollment and account settings are protected with machine-scoped Windows DPAPI.
- Replay prevention, independent RDP OTP and recovery failure limits, and audit logs.
- Administrator controls for local users and RDP firewall settings.

The service is installed as `2FA-RDP-Service` and configured to start automatically. If the service is stopped, the Credential Provider allows the normal Windows password sign-in path; two-factor enforcement is unavailable until the service runs again.

## Requirements

- 64-bit Windows Server with the Windows SDK and Visual Studio C++ build tools to build the Credential Provider.
- Go 1.24.4 or newer.
- .NET Framework 4.8 runtime and targeting pack for the WPF management app.
- NSIS to build the setup executable.

The installer checks for .NET Framework 4.8. It does not install the framework automatically.

## Build on Windows

Open PowerShell in the repository root and run:

```powershell
./installer/build-windows.ps1
```

The script builds the Go service and core helper, publishes the management app, builds the native Credential Provider, and creates `dist/RDP-2FA-Setup.exe`. Build outputs under `dist/` are generated and are not part of the source repository.

## Data and security

Enrollment data is keyed by Windows SID and stored under `%ProgramData%\RDP-2FA\Data`. The service applies protected storage permissions. Recovery answers are hashed and are not logged. Audit records do not contain passwords, submitted OTP codes, TOTP secrets, or recovery answers.

When RDP-2FA is uninstalled, the installer removes the application data. Review the installer source and test it in a disposable Windows environment before using it on a production server.

## Contributions

Issues and pull requests are welcome. Please do not include real usernames, public IP addresses, enrollment files, secrets, or server screenshots in issues or test fixtures. Use documentation-only IP ranges from [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) in examples.

## About

Developed and secured by the OperaVPS Ltd Team. Project website: <https://operavps.com>. Source and issue tracker: <https://github.com/operavps/RDP-2FA>.
