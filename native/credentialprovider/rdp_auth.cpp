#include <windows.h>
#include <sddl.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <cwchar>
#include <cstring>
#include <cstdlib>
#include <string>
#include "Dll.h"
#include "rdp_auth.h"
#include "session.h"

HRESULT ResolveAccountSid(PCWSTR accountName, PWSTR* sidText)
{
    if (!accountName || !*accountName || !sidText) return E_INVALIDARG;
    *sidText = nullptr;
    DWORD sidBytes = 0, domainChars = 0;
    SID_NAME_USE use;
    LookupAccountNameW(nullptr, accountName, nullptr, &sidBytes, nullptr, &domainChars, &use);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || sidBytes == 0) return HRESULT_FROM_WIN32(GetLastError());
    PSID sid = LocalAlloc(LMEM_FIXED, sidBytes);
    PWSTR domain = static_cast<PWSTR>(LocalAlloc(LMEM_FIXED, (domainChars + 1) * sizeof(WCHAR)));
    if (!sid || !domain) { if (sid) LocalFree(sid); if (domain) LocalFree(domain); return E_OUTOFMEMORY; }
    if (!LookupAccountNameW(nullptr, accountName, sid, &sidBytes, domain, &domainChars, &use)) {
        DWORD error = GetLastError(); LocalFree(sid); LocalFree(domain); return HRESULT_FROM_WIN32(error);
    }
    LocalFree(domain);
    if (!ConvertSidToStringSidW(sid, sidText)) { DWORD error = GetLastError(); LocalFree(sid); return HRESULT_FROM_WIN32(error); }
    LocalFree(sid);
    return S_OK;
}

BOOL SplitQualifiedName(PCWSTR accountName, PCWSTR machineName, PWSTR domain, size_t domainChars, PWSTR username, size_t usernameChars)
{
    if (!accountName || !*accountName || !machineName || !domain || !username) return FALSE;
    const WCHAR* slash = wcschr(accountName, L'\\');
    if (slash) {
        size_t n = static_cast<size_t>(slash - accountName);
        if (!n || !slash[1] || n >= domainChars || wcslen(slash + 1) >= usernameChars) return FALSE;
        CopyMemory(domain, accountName, n * sizeof(WCHAR)); domain[n] = L'\0';
        return SUCCEEDED(StringCchCopyW(username, usernameChars, slash + 1));
    }
    if (wcschr(accountName, L'@')) { domain[0] = L'\0'; return SUCCEEDED(StringCchCopyW(username, usernameChars, accountName)); }
    if (FAILED(StringCchCopyW(domain, domainChars, machineName))) return FALSE;
    return SUCCEEDED(StringCchCopyW(username, usernameChars, accountName));
}

static std::wstring JsonEscape(PCWSTR value)
{
    std::wstring escaped;
    for (const WCHAR* p = value ? value : L""; *p; ++p) {
        switch (*p) {
        case L'"': escaped += L"\\\""; break;
        case L'\\': escaped += L"\\\\"; break;
        case L'\n': escaped += L"\\n"; break;
        case L'\r': escaped += L"\\r"; break;
        case L'\t': escaped += L"\\t"; break;
        default: escaped += *p; break;
        }
    }
    return escaped;
}

static HRESULT RunCore(PCWSTR request, char* output, DWORD outputChars, DWORD timeoutMs = 15000)
{
    WCHAR module[MAX_PATH] = {};
    DWORD moduleChars = GetModuleFileNameW(HINST_THISDLL, module, ARRAYSIZE(module));
    if (!moduleChars || moduleChars >= ARRAYSIZE(module)) return HRESULT_FROM_WIN32(GetLastError());
    if (!PathRemoveFileSpecW(module) || !PathAppendW(module, L"RDP-2FA-Core.exe")) return HRESULT_FROM_WIN32(GetLastError());
    WCHAR commandLine[MAX_PATH + 8] = {};
    HRESULT hr = StringCchPrintfW(commandLine, ARRAYSIZE(commandLine), L"\"%s\"", module);
    if (FAILED(hr)) return hr;

    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
    HANDLE childIn = nullptr, parentIn = nullptr, parentOut = nullptr, childOut = nullptr;
    if (!CreatePipe(&childIn, &parentIn, &sa, 0) || !CreatePipe(&parentOut, &childOut, &sa, 0)) {
        DWORD error = GetLastError();
        if (childIn) CloseHandle(childIn); if (parentIn) CloseHandle(parentIn);
        if (parentOut) CloseHandle(parentOut); if (childOut) CloseHandle(childOut);
        return HRESULT_FROM_WIN32(error);
    }
    SetHandleInformation(parentIn, HANDLE_FLAG_INHERIT, 0); SetHandleInformation(parentOut, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW startup = {}; startup.cb = sizeof(startup); startup.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE; startup.hStdInput = childIn; startup.hStdOutput = childOut; startup.hStdError = childOut;
    PROCESS_INFORMATION process = {};
    if (!CreateProcessW(module, commandLine, nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
        DWORD error = GetLastError(); CloseHandle(childIn); CloseHandle(parentIn); CloseHandle(parentOut); CloseHandle(childOut); return HRESULT_FROM_WIN32(error);
    }
    CloseHandle(childIn); CloseHandle(childOut);
    int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, request, -1, nullptr, 0, nullptr, nullptr);
    if (!bytes) hr = HRESULT_FROM_WIN32(GetLastError());
    else {
        std::string utf8(static_cast<size_t>(bytes), '\0');
        if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, request, -1, utf8.data(), bytes, nullptr, nullptr)) hr = HRESULT_FROM_WIN32(GetLastError());
        else {
            DWORD written = 0;
            if (!WriteFile(parentIn, utf8.data(), bytes - 1, &written, nullptr) || written != static_cast<DWORD>(bytes - 1)) hr = HRESULT_FROM_WIN32(GetLastError());
        }
        SecureZeroMemory(utf8.data(), utf8.size());
    }
    CloseHandle(parentIn);
    if (SUCCEEDED(hr) && WaitForSingleObject(process.hProcess, timeoutMs) == WAIT_OBJECT_0) {
        DWORD total = 0;
        while (total + 1 < outputChars) {
            DWORD got = 0;
            if (!ReadFile(parentOut, output + total, outputChars - total - 1, &got, nullptr) || got == 0) break;
            total += got;
        }
        output[total] = '\0';
    } else {
        if (SUCCEEDED(hr)) hr = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
        TerminateProcess(process.hProcess, ERROR_TIMEOUT);
    }
    CloseHandle(parentOut); CloseHandle(process.hThread); CloseHandle(process.hProcess);
    return hr;
}

static BOOL IsOK(const char* output) { return output && strstr(output, "\"ok\":true") != nullptr; }
static bool ExtractJsonString(const char* output, const char* name, std::wstring& value)
{
    char marker[32] = {}; StringCchPrintfA(marker, ARRAYSIZE(marker), "\"%s\":\"", name);
    const char* start = strstr(output, marker); if (!start) return false; start += strlen(marker);
    const char* end = strchr(start, '"'); if (!end) return false;
    int count = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, start, static_cast<int>(end - start), nullptr, 0);
    if (count <= 0) return false;
    value.resize(static_cast<size_t>(count));
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, start, static_cast<int>(end - start), value.data(), count) > 0;
}

static bool ExtractJsonBool(const char* output, const char* name)
{
    char marker[40] = {};
    StringCchPrintfA(marker, ARRAYSIZE(marker), "\"%s\":true", name);
    return output && strstr(output, marker) != nullptr;
}

static bool ExtractJsonInt(const char* output, const char* name, int* value)
{
    if (!output || !name || !value) return false;
    char marker[48] = {};
    if (FAILED(StringCchPrintfA(marker, ARRAYSIZE(marker), "\"%s\":", name))) return false;
    const char* start = strstr(output, marker);
    if (!start) return false;
    start += strlen(marker);
    char* end = nullptr;
    long parsed = strtol(start, &end, 10);
    if (end == start || parsed < 0 || parsed > 100) return false;
    *value = static_cast<int>(parsed);
    return true;
}

HRESULT IsSecondFactorRequired(PCWSTR sidText, BOOL console, BOOL* required, BOOL* enrollmentReminder)
{
    if (!sidText || !required || !enrollmentReminder) return E_INVALIDARG;
    *required = TRUE; // Status lookup failures must not make an enrolled login pass.
    *enrollmentReminder = FALSE;
    std::wstring request = L"{\"operation\":\"login_status\",\"sid\":\"";
    request += sidText;
    request += L"\",\"console\":";
    request += console ? L"true}\n" : L"false}\n";
    char output[2048] = {};
    HRESULT hr = RunCore(request.c_str(), output, ARRAYSIZE(output), 2000);
    if (SUCCEEDED(hr) && IsOK(output)) {
        *required = ExtractJsonBool(output, "otp_required") ? TRUE : FALSE;
        *enrollmentReminder = ExtractJsonBool(output, "enrollment_required") ? TRUE : FALSE;
    } else if (SUCCEEDED(hr))
        hr = E_FAIL;
    SecureZeroMemory(output, sizeof(output));
    SecureZeroMemory(request.data(), request.size() * sizeof(WCHAR));
    return hr;
}

HRESULT RDPProtectionActive(BOOL* active)
{
    if (!active) return E_INVALIDARG;
    *active = TRUE; // Fail closed when the enrollment inventory cannot be read.
    char output[2048] = {};
    HRESULT hr = RunCore(L"{\"operation\":\"rdp_protection_active\"}\n", output, ARRAYSIZE(output), 2000);
    if (SUCCEEDED(hr) && IsOK(output))
        *active = ExtractJsonBool(output, "rdp_protection_active") ? TRUE : FALSE;
    else if (SUCCEEDED(hr))
        hr = E_FAIL;
    SecureZeroMemory(output, sizeof(output));
    return hr;
}

HRESULT VerifyRdpSecondFactor(PCWSTR sidText, PCWSTR username, PCWSTR code, BOOL console, DWORD sessionId, BOOL* allowed, BOOL* otpRequired, BOOL* blocked, int* attemptsRemaining)
{
    if (!sidText || !allowed || !otpRequired || !blocked || !attemptsRemaining) return E_INVALIDARG;
    *allowed = FALSE;
    *otpRequired = FALSE;
    *blocked = FALSE;
    *attemptsRemaining = -1;
    std::wstring request = L"{\"operation\":\"verify_login\",\"sid\":\"";
    request += sidText;
    request += L"\",\"username\":\"" + JsonEscape(username);
    request += L"\",\"session_id\":" + std::to_wstring(sessionId);
    request += L",\"code\":\"";
    request += code ? code : L"";
    request += L"\",\"console\":";
    request += console ? L"true" : L"false";
    request += L"}\n";
    char output[4096] = {}; HRESULT hr = RunCore(request.c_str(), output, ARRAYSIZE(output), 5000);
    if (SUCCEEDED(hr)) { *allowed = IsOK(output); *otpRequired = ExtractJsonBool(output, "enrolled"); *blocked = strstr(output, "blocked until") != nullptr; (void)ExtractJsonInt(output, "attempts_remaining", attemptsRemaining); }
    SecureZeroMemory(output, sizeof(output));
    SecureZeroMemory(request.data(), request.size() * sizeof(WCHAR));
    return hr;
}

HRESULT GetRecoveryQuestions(PCWSTR sidText, PWSTR prompts[3])
{
    if (!sidText || !prompts) return E_INVALIDARG;
    prompts[0] = prompts[1] = prompts[2] = nullptr;
    std::wstring request = L"{\"operation\":\"recovery_questions_login\",\"sid\":\"";
    request += sidText;
    request += L"\"}\n";
    char output[4096] = {}; HRESULT hr = RunCore(request.c_str(), output, ARRAYSIZE(output));
    if (SUCCEEDED(hr) && IsOK(output)) {
        const char* keys[] = { "q1", "q2", "q3" };
        for (int i = 0; i < 3 && SUCCEEDED(hr); ++i) {
            std::wstring prompt;
            if (!ExtractJsonString(output, keys[i], prompt)) { hr = E_FAIL; break; }
            hr = SHStrDupW(prompt.c_str(), &prompts[i]);
        }
    } else if (SUCCEEDED(hr)) hr = E_FAIL;
    if (FAILED(hr)) { for (int i = 0; i < 3; ++i) { CoTaskMemFree(prompts[i]); prompts[i] = nullptr; } }
    SecureZeroMemory(output, sizeof(output)); return hr;
}

HRESULT RecoverLogin(PCWSTR sidText, PCWSTR username, PCWSTR const answers[3], BOOL console, DWORD sessionId, BOOL* allowed, BOOL* blocked, int* attemptsRemaining)
{
    if (!sidText || !answers || !allowed || !blocked || !attemptsRemaining) return E_INVALIDARG;
    *allowed = FALSE;
    *blocked = FALSE;
    *attemptsRemaining = -1;
    std::wstring request = L"{\"operation\":\"recover_login\",\"sid\":\"";
    request += sidText;
    request += L"\",\"username\":\"" + JsonEscape(username);
    request += L"\",\"session_id\":" + std::to_wstring(sessionId);
    request += L",\"console\":";
    request += console ? L"true" : L"false";
    request += L",\"answers\":[\"";
    request += JsonEscape(answers[0]);
    request += L"\",\"";
    request += JsonEscape(answers[1]);
    request += L"\",\"";
    request += JsonEscape(answers[2]);
    request += L"\"]}\n";
    char output[4096] = {}; HRESULT hr = RunCore(request.c_str(), output, ARRAYSIZE(output));
    if (SUCCEEDED(hr)) { *allowed = IsOK(output); *blocked = strstr(output, "blocked until") != nullptr; (void)ExtractJsonInt(output, "attempts_remaining", attemptsRemaining); }
    SecureZeroMemory(output, sizeof(output));
    SecureZeroMemory(request.data(), request.size() * sizeof(WCHAR));
    return hr;
}

HRESULT RecordWindowsLogonResult(PCWSTR username, PCWSTR method, BOOL console, DWORD sessionId, BOOL success)
{
    PWSTR sid = nullptr;
    HRESULT hr = ResolveAccountSid(username, &sid);
    if (FAILED(hr)) return hr;
    std::wstring request = L"{\"operation\":\"audit_login_result\",\"sid\":\"";
    request += sid;
    request += L"\",\"username\":\"" + JsonEscape(username);
    request += L"\",\"session_id\":" + std::to_wstring(sessionId);
    request += L",\"method\":\"" + JsonEscape(method);
    request += L"\",\"outcome\":\"" + std::wstring(success ? L"success" : L"failure");
    request += L"\",\"console\":";
    request += console ? L"true}" : L"false}";
    char output[2048] = {};
    hr = RunCore(request.c_str(), output, ARRAYSIZE(output), 1000);
    SecureZeroMemory(output, sizeof(output));
    LocalFree(sid);
    return hr;
}

BOOL ConsoleProtectionActive()
{
    char output[4096] = {}; HRESULT hr = RunCore(L"{\"operation\":\"console_protection_active\"}\n", output, ARRAYSIZE(output));
    BOOL active = SUCCEEDED(hr) && IsOK(output) && strstr(output, "\"console_enabled\":true") != nullptr;
    SecureZeroMemory(output, sizeof(output)); return active;
}
