#pragma once

#include <windows.h>

HRESULT ResolveAccountSid(PCWSTR accountName, PWSTR* sidText);
BOOL SplitQualifiedName(PCWSTR accountName, PCWSTR machineName,
                        PWSTR domain, size_t domainChars,
                        PWSTR username, size_t usernameChars);
HRESULT IsSecondFactorRequired(PCWSTR sidText, BOOL console, BOOL* required, BOOL* enrollmentReminder);
HRESULT RDPProtectionActive(BOOL* active);
HRESULT VerifyRdpSecondFactor(PCWSTR sidText, PCWSTR username, PCWSTR code, BOOL console, DWORD sessionId, BOOL* allowed, BOOL* otpRequired, BOOL* blocked, int* attemptsRemaining);
HRESULT GetRecoveryQuestions(PCWSTR sidText, PWSTR prompts[3]);
HRESULT RecoverLogin(PCWSTR sidText, PCWSTR username, PCWSTR const answers[3], BOOL console, DWORD sessionId, BOOL* allowed, BOOL* blocked, int* attemptsRemaining);
HRESULT RecordWindowsLogonResult(PCWSTR username, PCWSTR method, BOOL console, DWORD sessionId, BOOL success);
BOOL ConsoleProtectionActive();
