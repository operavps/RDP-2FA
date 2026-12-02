#pragma once

#include <windows.h>

BOOL IsCurrentSessionRemoteDesktop();
DWORD CurrentSessionId();
BOOL IsRDP2FAServiceRunning();
