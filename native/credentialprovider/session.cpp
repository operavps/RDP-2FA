#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wtsapi32.h>
#include <strsafe.h>
#include "session.h"

#pragma comment(lib, "Wtsapi32.lib")

DWORD CurrentSessionId()
{
    DWORD sessionId = 0;
    return ProcessIdToSessionId(GetCurrentProcessId(), &sessionId) ? sessionId : 0;
}

BOOL IsRDP2FAServiceRunning()
{
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return FALSE;
    SC_HANDLE service = OpenServiceW(manager, L"2FA-RDP-Service", SERVICE_QUERY_STATUS);
    CloseServiceHandle(manager);
    if (!service) return FALSE;
    SERVICE_STATUS_PROCESS status = {};
    DWORD bytes = 0;
    BOOL running = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
        reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytes) &&
        status.dwCurrentState == SERVICE_RUNNING;
    CloseServiceHandle(service);
    return running;
}

BOOL IsCurrentSessionRemoteDesktop()
{
    DWORD sessionId = CurrentSessionId();
    if (sessionId == 0)
        return FALSE;

    LPWSTR information = nullptr;
    DWORD bytes = 0;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessionId,
                                    WTSClientProtocolType, &information, &bytes) && information && bytes >= sizeof(USHORT))
    {
        USHORT protocol = *reinterpret_cast<USHORT*>(information);
        WTSFreeMemory(information);
        return protocol == 2; // WTS protocol 2 is Remote Desktop Protocol.
    }
    if (information)
        WTSFreeMemory(information);

    // Some LogonUI call paths do not expose protocol data until the session is
    // fully connected. Treat a non-console session as remote in that case.
    DWORD consoleSession = WTSGetActiveConsoleSessionId();
    return consoleSession != 0xFFFFFFFF && sessionId != consoleSession;
}

