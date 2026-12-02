//
// THIS CODE AND INFORMATION IS PROVIDED "AS IS" WITHOUT WARRANTY OF
// ANY KIND, EITHER EXPRESSED OR IMPLIED, INCLUDING BUT NOT LIMITED TO
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND/OR FITNESS FOR A
// PARTICULAR PURPOSE.
//
// Copyright (c) Microsoft Corporation. All rights reserved.
//
//

#ifndef WIN32_NO_STATUS
#include <ntstatus.h>
#define WIN32_NO_STATUS
#endif
#include <unknwn.h>
#include <cwchar>
#include <strsafe.h>
#include "CSampleCredential.h"
#include "guid.h"
#include "rdp_auth.h"
#include "session.h"

static void TraceLoginStage(PCWSTR stage, ULONGLONG started, HRESULT result)
{
    WCHAR message[192] = {};
    StringCchPrintfW(message, ARRAYSIZE(message), L"RDP-2FA sign-in stage=%s elapsed_ms=%llu result=0x%08X\n",
        stage, GetTickCount64() - started, static_cast<unsigned int>(result));
    OutputDebugStringW(message);
}

static BOOL ValidateWindowsPassword(PCWSTR account, PCWSTR password)
{
    if (!account || !*account || !password || !*password) return FALSE;
    WCHAR domain[256] = {};
    WCHAR username[512] = {};
    WCHAR machine[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD machineChars = ARRAYSIZE(machine);
    if (!GetComputerNameW(machine, &machineChars)) return FALSE;
    if (!SplitQualifiedName(account, machine, domain, ARRAYSIZE(domain), username, ARRAYSIZE(username))) return FALSE;
    HANDLE token = nullptr;
    BOOL valid = LogonUserW(username, domain[0] ? domain : nullptr, password,
                            LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, &token);
    if (token) CloseHandle(token);
    SecureZeroMemory(username, sizeof(username));
    return valid;
}

// CSampleCredential ////////////////////////////////////////////////////////

CSampleCredential::CSampleCredential():
    _cRef(1),
    _pCredProvCredentialEvents(NULL)
{
    DllAddRef();

    ZeroMemory(_rgCredProvFieldDescriptors, sizeof(_rgCredProvFieldDescriptors));
    ZeroMemory(_rgFieldStatePairs, sizeof(_rgFieldStatePairs));
    ZeroMemory(_rgFieldStrings, sizeof(_rgFieldStrings));
}

CSampleCredential::~CSampleCredential()
{
    const DWORD sensitiveFields[] = { SFI_PASSWORD, SFI_OTP, SFI_RECOVERY_A1, SFI_RECOVERY_A2, SFI_RECOVERY_A3 };
    for (DWORD field : sensitiveFields)
    {
        if (_rgFieldStrings[field])
        {
            size_t len = lstrlen(_rgFieldStrings[field]);
            SecureZeroMemory(_rgFieldStrings[field], len * sizeof(*_rgFieldStrings[field]));
        }
    }
    for (int i = 0; i < ARRAYSIZE(_rgFieldStrings); i++)
    {
        CoTaskMemFree(_rgFieldStrings[i]);
        CoTaskMemFree(_rgCredProvFieldDescriptors[i].pszLabel);
    }

    DllRelease();
}

// Initializes one credential with the field information passed in.
// Set the value of the SFI_USERNAME field to pwzUsername.
// Optionally takes a password for the SetSerialization case.
HRESULT CSampleCredential::Initialize(
    __in CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    __in const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* rgcpfd,
    __in const FIELD_STATE_PAIR* rgfsp,
    __in PCWSTR pwzUsername,
    __in PCWSTR pwzPassword,
    __in BOOL remoteSerialization
    )
{
    HRESULT hr = S_OK;

    _cpus = cpus;

    // Copy the field descriptors for each field. This is useful if you want to vary the 
    // field descriptors based on what Usage scenario the credential was created for.
    for (DWORD i = 0; SUCCEEDED(hr) && i < ARRAYSIZE(_rgCredProvFieldDescriptors); i++)
    {
        _rgFieldStatePairs[i] = rgfsp[i];
        hr = FieldDescriptorCopy(rgcpfd[i], &_rgCredProvFieldDescriptors[i]);
    }

    // Initialize the String values of all the fields.
    if (SUCCEEDED(hr))
    {
        hr = SHStrDupW(L"RDP-2FA sign-in", &_rgFieldStrings[SFI_TITLE]);
    }
    if (SUCCEEDED(hr))
    {
        hr = SHStrDupW(pwzUsername, &_rgFieldStrings[SFI_USERNAME]);
    }
    if (SUCCEEDED(hr))
    {
        hr = SHStrDupW(pwzPassword ? pwzPassword : L"", &_rgFieldStrings[SFI_PASSWORD]);
    }
    _remoteSignIn = remoteSerialization || IsCurrentSessionRemoteDesktop();
    if (SUCCEEDED(hr) && remoteSerialization && pwzPassword && *pwzPassword)
    {
        _prefilledRDP = TRUE;
        // The RDP client already collected these values. Keep only the OTP
        // field visible on the server sign-in screen.
        _rgFieldStatePairs[SFI_USERNAME].cpfs = CPFS_HIDDEN;
        _rgFieldStatePairs[SFI_PASSWORD].cpfs = CPFS_HIDDEN;
    }
    if (SUCCEEDED(hr))
    {
        hr = SHStrDupW(L"", &_rgFieldStrings[SFI_OTP]);
    }
    if (SUCCEEDED(hr))
    {
        hr = SHStrDupW(L"Submit", &_rgFieldStrings[SFI_SUBMIT_BUTTON]);
    }
    if (SUCCEEDED(hr)) hr = SHStrDupW(L"Can't access your authenticator? Recover with answers", &_rgFieldStrings[SFI_RECOVER_LINK]);
    if (SUCCEEDED(hr)) hr = SHStrDupW(L"Answer your saved recovery questions", &_rgFieldStrings[SFI_RECOVERY_TITLE]);
    if (SUCCEEDED(hr)) hr = SHStrDupW(L"", &_rgFieldStrings[SFI_RECOVERY_Q1]);
    if (SUCCEEDED(hr)) hr = SHStrDupW(L"", &_rgFieldStrings[SFI_RECOVERY_A1]);
    if (SUCCEEDED(hr)) hr = SHStrDupW(L"", &_rgFieldStrings[SFI_RECOVERY_Q2]);
    if (SUCCEEDED(hr)) hr = SHStrDupW(L"", &_rgFieldStrings[SFI_RECOVERY_A2]);
    if (SUCCEEDED(hr)) hr = SHStrDupW(L"", &_rgFieldStrings[SFI_RECOVERY_Q3]);
    if (SUCCEEDED(hr)) hr = SHStrDupW(L"", &_rgFieldStrings[SFI_RECOVERY_A3]);
    if (SUCCEEDED(hr)) hr = SHStrDupW(L"", &_rgFieldStrings[SFI_RECOVERY_CONSENT]);

    if (SUCCEEDED(hr) && _rgFieldStrings[SFI_USERNAME] && *_rgFieldStrings[SFI_USERNAME])
    {
        RefreshOTPRequirement(FALSE);
        if (_prefilledRDP && _otpRequirementKnown && !_otpRequired && !_enrollmentReminder)
            _autoSubmitPending = TRUE;
    }

    return hr;
}

void CSampleCredential::ApplyOTPVisibility(BOOL updateUI)
{
    BOOL showOTP = !_recoveryMode && _otpRequired;
    BOOL showRecoveryLink = _recoveryMode || _otpRequired;
    BOOL showSubmit = _enrollmentReminder || !(_prefilledRDP && _otpRequirementKnown && !_otpRequired && !_recoveryMode);
    _rgFieldStatePairs[SFI_OTP].cpfs = showOTP ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN;
    _rgFieldStatePairs[SFI_RECOVER_LINK].cpfs = showRecoveryLink ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN;
    _rgFieldStatePairs[SFI_SUBMIT_BUTTON].cpfs = showSubmit ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN;

    CoTaskMemFree(_rgFieldStrings[SFI_TITLE]);
    _rgFieldStrings[SFI_TITLE] = nullptr;
    SHStrDupW(_enrollmentReminder ? L"2FA enrollment required - enroll after signing in" : L"RDP-2FA sign-in", &_rgFieldStrings[SFI_TITLE]);

    if (!updateUI || !_pCredProvCredentialEvents)
        return;

    _pCredProvCredentialEvents->SetFieldState(this, SFI_OTP, showOTP ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN);
    _pCredProvCredentialEvents->SetFieldState(this, SFI_RECOVER_LINK, showRecoveryLink ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN);
    _pCredProvCredentialEvents->SetFieldState(this, SFI_SUBMIT_BUTTON, showSubmit ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN);
    DWORD adjacentTo = _recoveryMode ? SFI_RECOVERY_CONSENT :
        (_otpRequired ? SFI_OTP :
            (_rgFieldStatePairs[SFI_PASSWORD].cpfs != CPFS_HIDDEN ? SFI_PASSWORD : SFI_TITLE));
    _pCredProvCredentialEvents->SetFieldSubmitButton(this, SFI_SUBMIT_BUTTON, adjacentTo);
    if (_rgFieldStrings[SFI_TITLE]) _pCredProvCredentialEvents->SetFieldString(this, SFI_TITLE, _rgFieldStrings[SFI_TITLE]);
}

void CSampleCredential::RefreshOTPRequirement(BOOL updateUI)
{
    BOOL required = TRUE; // Fail closed if account status cannot be read.
    BOOL enrollmentReminder = FALSE;
    BOOL known = FALSE;
    PWSTR sid = nullptr;
    if (_rgFieldStrings[SFI_USERNAME] && *_rgFieldStrings[SFI_USERNAME] &&
        SUCCEEDED(ResolveAccountSid(_rgFieldStrings[SFI_USERNAME], &sid)))
    {
        if (SUCCEEDED(IsSecondFactorRequired(sid, !IsRemoteSignIn(), &required, &enrollmentReminder)))
            known = TRUE;
        LocalFree(sid);
    }
    _otpRequirementKnown = known;
    _otpRequired = required;
    _enrollmentReminder = known && enrollmentReminder;
    ApplyOTPVisibility(updateUI);
}

BOOL CSampleCredential::IsRemoteSignIn() const
{
    return _remoteSignIn || IsCurrentSessionRemoteDesktop();
}

// LogonUI calls this in order to give us a callback in case we need to notify it of anything.
HRESULT CSampleCredential::Advise(
    __in ICredentialProviderCredentialEvents* pcpce
    )
{
    if (_pCredProvCredentialEvents != NULL)
    {
        _pCredProvCredentialEvents->Release();
    }
    _pCredProvCredentialEvents = pcpce;
    _pCredProvCredentialEvents->AddRef();
    return S_OK;
}

// LogonUI calls this to tell us to release the callback.
HRESULT CSampleCredential::UnAdvise()
{
    if (_pCredProvCredentialEvents)
    {
        _pCredProvCredentialEvents->Release();
    }
    _pCredProvCredentialEvents = NULL;
    return S_OK;
}

// LogonUI calls this function when our tile is selected (zoomed).
// If you simply want fields to show/hide based on the selected state,
// there's no need to do anything here - you can set that up in the 
// field definitions.  But if you want to do something
// more complicated, like change the contents of a field when the tile is
// selected, you would do it here.
HRESULT CSampleCredential::SetSelected(__out BOOL* pbAutoLogon)  
{
    *pbAutoLogon = _autoSubmitPending;
    _autoSubmitPending = FALSE;

    return S_OK;
}

// Similarly to SetSelected, LogonUI calls this when your tile was selected
// and now no longer is. The most common thing to do here (which we do below)
// is to clear out the password field.
HRESULT CSampleCredential::SetDeselected()
{
    HRESULT hr = S_OK;
    const DWORD fields[] = { SFI_PASSWORD, SFI_OTP, SFI_RECOVERY_A1, SFI_RECOVERY_A2, SFI_RECOVERY_A3 };
    for (DWORD field : fields)
    {
        if (_rgFieldStrings[field])
        {
            size_t len = lstrlen(_rgFieldStrings[field]);
            SecureZeroMemory(_rgFieldStrings[field], len * sizeof(*_rgFieldStrings[field]));
            CoTaskMemFree(_rgFieldStrings[field]);
            _rgFieldStrings[field] = nullptr;
            hr = SHStrDupW(L"", &_rgFieldStrings[field]);
        }
        if (SUCCEEDED(hr) && _pCredProvCredentialEvents && _rgFieldStrings[field])
        {
            _pCredProvCredentialEvents->SetFieldString(this, field, _rgFieldStrings[field]);
        }
    }

    return hr;
}

// Gets info for a particular field of a tile. Called by logonUI to get information to 
// display the tile.
HRESULT CSampleCredential::GetFieldState(
    __in DWORD dwFieldID,
    __out CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
    __out CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis
    )
{
    HRESULT hr;

    // Validate paramters.
    if ((dwFieldID < ARRAYSIZE(_rgFieldStatePairs)) && pcpfs && pcpfis)
    {
        *pcpfs = _rgFieldStatePairs[dwFieldID].cpfs;
        if (_recoveryMode && dwFieldID == SFI_OTP) *pcpfs = CPFS_HIDDEN;
        if (_recoveryMode && dwFieldID == SFI_RECOVERY_TITLE) *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
        if (_recoveryMode && dwFieldID == SFI_RECOVERY_CONSENT)
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
        if (_recoveryMode && dwFieldID >= SFI_RECOVERY_Q1 && dwFieldID <= SFI_RECOVERY_A3)
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
        if (!_recoveryMode && dwFieldID >= SFI_RECOVERY_TITLE) *pcpfs = CPFS_HIDDEN;
        *pcpfis = _rgFieldStatePairs[dwFieldID].cpfis;

        hr = S_OK;
    }
    else
    {
        hr = E_INVALIDARG;
    }
    return hr;
}

// Sets ppwsz to the string value of the field at the index dwFieldID.
HRESULT CSampleCredential::GetStringValue(
    __in DWORD dwFieldID, 
    __deref_out PWSTR* ppwsz
    )
{
    HRESULT hr;

    // Check to make sure dwFieldID is a legitimate index.
    if (dwFieldID < ARRAYSIZE(_rgCredProvFieldDescriptors) && ppwsz) 
    {
        // Make a copy of the string and return that. The caller
        // is responsible for freeing it.
        hr = SHStrDupW(_rgFieldStrings[dwFieldID], ppwsz);
    }
    else
    {
        hr = E_INVALIDARG;
    }

    return hr;
}

// Gets the image to show in the user tile.
HRESULT CSampleCredential::GetBitmapValue(
    __in DWORD dwFieldID, 
    __out HBITMAP* phbmp
    )
{
    HRESULT hr;
    if ((SFI_TILEIMAGE == dwFieldID) && phbmp)
    {
        HBITMAP hbmp = LoadBitmap(HINST_THISDLL, MAKEINTRESOURCE(IDB_TILE_IMAGE));
        if (hbmp != NULL)
        {
            hr = S_OK;
            *phbmp = hbmp;
        }
        else
        {
            hr = HRESULT_FROM_WIN32(GetLastError());
        }
    }
    else
    {
        hr = E_INVALIDARG;
    }

    return hr;
}

// Sets pdwAdjacentTo to the index of the field the submit button should be 
// adjacent to. We recommend that the submit button is placed next to the last
// field which the user is required to enter information in. Optional fields
// should be below the submit button.
HRESULT CSampleCredential::GetSubmitButtonValue(
    __in DWORD dwFieldID,
    __out DWORD* pdwAdjacentTo
    )
{
    HRESULT hr;

    // Validate parameters.
    if ((SFI_SUBMIT_BUTTON == dwFieldID) && pdwAdjacentTo)
    {
        // pdwAdjacentTo is a pointer to the fieldID you want the submit button to appear next to.
        // Recovery answers and consent are all required before continuing, so
        // place the submit button after the consent checkbox in recovery mode.
        *pdwAdjacentTo = _recoveryMode ? SFI_RECOVERY_CONSENT :
            (_otpRequired ? SFI_OTP :
                (_rgFieldStatePairs[SFI_PASSWORD].cpfs != CPFS_HIDDEN ? SFI_PASSWORD : SFI_TITLE));
        hr = S_OK;
    }
    else
    {
        hr = E_INVALIDARG;
    }
    return hr;
}

// Sets the value of a field which can accept a string as a value.
// This is called on each keystroke when a user types into an edit field.
HRESULT CSampleCredential::SetStringValue(
    __in DWORD dwFieldID, 
    __in PCWSTR pwz      
    )
{
    HRESULT hr;

    // Validate parameters.
    if (dwFieldID < ARRAYSIZE(_rgCredProvFieldDescriptors) && 
       (CPFT_EDIT_TEXT == _rgCredProvFieldDescriptors[dwFieldID].cpft || 
        CPFT_PASSWORD_TEXT == _rgCredProvFieldDescriptors[dwFieldID].cpft)) 
    {
        PWSTR* ppwszStored = &_rgFieldStrings[dwFieldID];
        if (dwFieldID >= SFI_RECOVERY_A1 && dwFieldID <= SFI_RECOVERY_A3 && *ppwszStored)
            SecureZeroMemory(*ppwszStored, lstrlen(*ppwszStored) * sizeof(**ppwszStored));
        CoTaskMemFree(*ppwszStored);
        hr = SHStrDupW(pwz, ppwszStored);
        if (SUCCEEDED(hr) && dwFieldID == SFI_USERNAME)
        {
            _otpRequirementKnown = FALSE;
            _otpRequired = TRUE;
            ApplyOTPVisibility(TRUE);
        }
        else if (SUCCEEDED(hr) && dwFieldID == SFI_PASSWORD && !_recoveryMode &&
                 !_otpRequirementKnown && _rgFieldStrings[SFI_USERNAME] && *_rgFieldStrings[SFI_USERNAME])
        {
            // In fallback username/password mode, wait until the username is
            // complete and the user begins the password field before querying.
            RefreshOTPRequirement(TRUE);
        }
    }
    else
    {
        hr = E_INVALIDARG;
    }

    return hr;
}

//------------- 
// The following methods are for logonUI to get the values of various UI elements and then communicate
// to the credential about what the user did in that field.  However, these methods are not implemented
// because our tile doesn't contain these types of UI elements
HRESULT CSampleCredential::GetCheckboxValue(
    __in DWORD dwFieldID, 
    __out BOOL* pbChecked,
    __deref_out PWSTR* ppwszLabel
    )
{
    if (dwFieldID != SFI_RECOVERY_CONSENT || !pbChecked || !ppwszLabel) return E_INVALIDARG;
    *pbChecked = _recoveryConsent;
    return SHStrDupW(s_rgCredProvFieldDescriptors[SFI_RECOVERY_CONSENT].pszLabel, ppwszLabel);
}

HRESULT CSampleCredential::GetComboBoxValueCount(
    __in DWORD dwFieldID, 
    __out DWORD* pcItems, 
    __out_range(<,*pcItems) DWORD* pdwSelectedItem
    )
{
    UNREFERENCED_PARAMETER(dwFieldID);
    UNREFERENCED_PARAMETER(pcItems);
    UNREFERENCED_PARAMETER(pdwSelectedItem);
    return E_NOTIMPL;
}

HRESULT CSampleCredential::GetComboBoxValueAt(
    __in DWORD dwFieldID, 
    __in DWORD dwItem,
    __deref_out PWSTR* ppwszItem
    )
{
    UNREFERENCED_PARAMETER(dwFieldID);
    UNREFERENCED_PARAMETER(dwItem);
    UNREFERENCED_PARAMETER(ppwszItem);
    return E_NOTIMPL;
}

HRESULT CSampleCredential::SetCheckboxValue(
    __in DWORD dwFieldID, 
    __in BOOL bChecked
    )
{
    if (dwFieldID != SFI_RECOVERY_CONSENT) return E_INVALIDARG;
    _recoveryConsent = bChecked;
    return S_OK;
}

HRESULT CSampleCredential::SetComboBoxSelectedValue(
    __in DWORD dwFieldId,
    __in DWORD dwSelectedItem
    )
{
    UNREFERENCED_PARAMETER(dwFieldId);
    UNREFERENCED_PARAMETER(dwSelectedItem);
    return E_NOTIMPL;
}

HRESULT CSampleCredential::CommandLinkClicked(__in DWORD dwFieldID)
{
    if (dwFieldID != SFI_RECOVER_LINK) return E_INVALIDARG;
    if (_recoveryMode)
    {
        _recoveryMode = FALSE;
        _recoveryConsent = FALSE;
        const DWORD answerFields[] = { SFI_RECOVERY_A1, SFI_RECOVERY_A2, SFI_RECOVERY_A3 };
        for (DWORD field : answerFields)
        {
            if (_rgFieldStrings[field])
            {
                SecureZeroMemory(_rgFieldStrings[field], lstrlen(_rgFieldStrings[field]) * sizeof(WCHAR));
                CoTaskMemFree(_rgFieldStrings[field]);
                _rgFieldStrings[field] = nullptr;
                SHStrDupW(L"", &_rgFieldStrings[field]);
                if (_pCredProvCredentialEvents && _rgFieldStrings[field]) _pCredProvCredentialEvents->SetFieldString(this, field, _rgFieldStrings[field]);
            }
        }
        for (DWORD i = SFI_RECOVERY_TITLE; i < SFI_NUM_FIELDS; ++i)
            if (_pCredProvCredentialEvents) _pCredProvCredentialEvents->SetFieldState(this, i, CPFS_HIDDEN);
        CoTaskMemFree(_rgFieldStrings[SFI_RECOVER_LINK]);
        HRESULT backHr = SHStrDupW(L"Can't access your authenticator? Recover with answers", &_rgFieldStrings[SFI_RECOVER_LINK]);
        CoTaskMemFree(_rgFieldStrings[SFI_SUBMIT_BUTTON]);
        SHStrDupW(L"Submit", &_rgFieldStrings[SFI_SUBMIT_BUTTON]);
        if (SUCCEEDED(backHr) && _pCredProvCredentialEvents) {
            _pCredProvCredentialEvents->SetFieldString(this, SFI_RECOVER_LINK, _rgFieldStrings[SFI_RECOVER_LINK]);
            _pCredProvCredentialEvents->SetFieldState(this, SFI_RECOVERY_CONSENT, CPFS_HIDDEN);
            _pCredProvCredentialEvents->SetFieldString(this, SFI_SUBMIT_BUTTON, L"Submit");
            if (!_otpRequirementKnown) RefreshOTPRequirement(FALSE);
            ApplyOTPVisibility(TRUE);
        }
        return backHr;
    }
    PWSTR sid = nullptr;
    HRESULT hr = ResolveAccountSid(_rgFieldStrings[SFI_USERNAME], &sid);
    if (FAILED(hr)) return hr;
    PWSTR prompts[3] = {};
    hr = GetRecoveryQuestions(sid, prompts);
    LocalFree(sid);
    if (FAILED(hr)) return hr;
    const DWORD labelFields[] = { SFI_RECOVERY_Q1, SFI_RECOVERY_Q2, SFI_RECOVERY_Q3 };
    for (int i = 0; i < 3; ++i)
    {
        CoTaskMemFree(_rgFieldStrings[labelFields[i]]);
        _rgFieldStrings[labelFields[i]] = prompts[i];
        if (_pCredProvCredentialEvents)
        {
            _pCredProvCredentialEvents->SetFieldString(this, labelFields[i], prompts[i]);
        }
    }
    _recoveryMode = TRUE;
    _recoveryConsent = FALSE;
    CoTaskMemFree(_rgFieldStrings[SFI_RECOVER_LINK]);
    hr = SHStrDupW(L"Back to authenticator code", &_rgFieldStrings[SFI_RECOVER_LINK]);
    CoTaskMemFree(_rgFieldStrings[SFI_SUBMIT_BUTTON]);
    SHStrDupW(L"Continue", &_rgFieldStrings[SFI_SUBMIT_BUTTON]);
    if (SUCCEEDED(hr) && _pCredProvCredentialEvents)
    {
        _pCredProvCredentialEvents->SetFieldString(this, SFI_RECOVER_LINK, _rgFieldStrings[SFI_RECOVER_LINK]);
        _pCredProvCredentialEvents->SetFieldState(this, SFI_RECOVER_LINK, CPFS_DISPLAY_IN_SELECTED_TILE);
        _pCredProvCredentialEvents->SetFieldState(this, SFI_RECOVERY_TITLE, CPFS_DISPLAY_IN_SELECTED_TILE);
        _pCredProvCredentialEvents->SetFieldState(this, SFI_RECOVERY_CONSENT, CPFS_DISPLAY_IN_SELECTED_TILE);
        for (DWORD field = SFI_RECOVERY_Q1; field <= SFI_RECOVERY_A3; ++field)
            _pCredProvCredentialEvents->SetFieldState(this, field, CPFS_DISPLAY_IN_SELECTED_TILE);
        _pCredProvCredentialEvents->SetFieldString(this, SFI_SUBMIT_BUTTON, L"Continue");
        ApplyOTPVisibility(TRUE);
    }
    return hr;
}
//------ end of methods for controls we don't have in our tile ----//

// Collect the username and password into a serialized credential for the correct usage scenario 
// (logon/unlock is what's demonstrated in this sample).  LogonUI then passes these credentials 
// back to the system to log on.
HRESULT CSampleCredential::GetSerialization(
    __out CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    __out CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs, 
    __deref_out_opt PWSTR* ppwszOptionalStatusText, 
    __out CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon
    )
{
    ULONGLONG serializationStarted = GetTickCount64();
    if (!pcpgsr || !pcpcs || !ppwszOptionalStatusText || !pcpsiOptionalStatusIcon)
        return E_INVALIDARG;
    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    *ppwszOptionalStatusText = nullptr;
    *pcpsiOptionalStatusIcon = CPSI_NONE;
    ZeroMemory(pcpcs, sizeof(*pcpcs));

    if (!_rgFieldStrings[SFI_USERNAME] || !*_rgFieldStrings[SFI_USERNAME] ||
        !_rgFieldStrings[SFI_PASSWORD] || !*_rgFieldStrings[SFI_PASSWORD])
    {
        SHStrDupW(L"Enter your Windows user name and password.", ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_WARNING;
        return S_OK;
    }

    if (_recoveryMode && !_recoveryConsent)
    {
        SHStrDupW(L"Confirm the recovery notice before continuing.", ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_WARNING;
        return S_OK;
    }

    PWSTR sid = nullptr;
    HRESULT hr = ResolveAccountSid(_rgFieldStrings[SFI_USERNAME], &sid);
    if (FAILED(hr))
    {
        SHStrDupW(L"The Windows account could not be resolved.", ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    BOOL allowed = FALSE;
    BOOL challengeBlocked = FALSE;
    int attemptsRemaining = -1;
    if (_recoveryMode)
    {
        if (!ValidateWindowsPassword(_rgFieldStrings[SFI_USERNAME], _rgFieldStrings[SFI_PASSWORD]))
        {
            (void)RecordWindowsLogonResult(_rgFieldStrings[SFI_USERNAME], L"recovery", !IsRemoteSignIn(), CurrentSessionId(), FALSE);
            LocalFree(sid);
            SHStrDupW(L"Windows username or password could not be verified. Recovery was not completed.", ppwszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }
        const PCWSTR answers[] = { _rgFieldStrings[SFI_RECOVERY_A1], _rgFieldStrings[SFI_RECOVERY_A2], _rgFieldStrings[SFI_RECOVERY_A3] };
        hr = RecoverLogin(sid, _rgFieldStrings[SFI_USERNAME], answers, !IsRemoteSignIn(), CurrentSessionId(), &allowed, &challengeBlocked, &attemptsRemaining);
        StringCchCopyW(_authMethod, ARRAYSIZE(_authMethod), L"recovery");
        const DWORD answerFields[] = { SFI_RECOVERY_A1, SFI_RECOVERY_A2, SFI_RECOVERY_A3 };
        for (DWORD field : answerFields)
        {
            if (_rgFieldStrings[field])
            {
                SecureZeroMemory(_rgFieldStrings[field], lstrlen(_rgFieldStrings[field]) * sizeof(WCHAR));
                CoTaskMemFree(_rgFieldStrings[field]);
                _rgFieldStrings[field] = nullptr;
                SHStrDupW(L"", &_rgFieldStrings[field]);
                if (_pCredProvCredentialEvents && _rgFieldStrings[field]) _pCredProvCredentialEvents->SetFieldString(this, field, _rgFieldStrings[field]);
            }
        }
        if (FAILED(hr) || !allowed)
        {
            LocalFree(sid);
            WCHAR message[256] = {};
            if (challengeBlocked)
                StringCchCopyW(message, ARRAYSIZE(message), L"0 attempts remaining. RDP recovery is blocked until 2FA is reset from console management.");
            else if (attemptsRemaining >= 0)
                StringCchPrintfW(message, ARRAYSIZE(message), L"Recovery answers are incorrect. %d attempts remaining before recovery is blocked.", attemptsRemaining);
            else
                StringCchCopyW(message, ARRAYSIZE(message), L"Recovery answers are incorrect or unavailable. Try again.");
            SHStrDupW(message, ppwszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }
    }
    else
    {
        BOOL otpRequired = TRUE;
        BOOL enrollmentReminder = FALSE;
        ULONGLONG stageStart = GetTickCount64();
        hr = IsSecondFactorRequired(sid, !IsRemoteSignIn(), &otpRequired, &enrollmentReminder);
        TraceLoginStage(L"account_status", stageStart, hr);
        if (FAILED(hr))
        {
            LocalFree(sid);
            SHStrDupW(L"RDP-2FA could not check this account's security status. No credentials were submitted. Try again shortly.", ppwszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }
        _otpRequirementKnown = TRUE;
        _otpRequired = otpRequired;
        _enrollmentReminder = enrollmentReminder;
        ApplyOTPVisibility(TRUE);
        if (!otpRequired)
        {
            // Windows still performs the authoritative password check. A fresh
            // service status confirms that no second factor is required, so do
            // not wait on a redundant verify_login request before serialization.
            allowed = TRUE;
            StringCchCopyW(_authMethod, ARRAYSIZE(_authMethod), L"none");
        }
        else
        {
            stageStart = GetTickCount64();
            hr = VerifyRdpSecondFactor(sid, _rgFieldStrings[SFI_USERNAME], _rgFieldStrings[SFI_OTP], !IsRemoteSignIn(), CurrentSessionId(), &allowed, &otpRequired, &challengeBlocked, &attemptsRemaining);
            TraceLoginStage(L"otp_verification", stageStart, hr);
            StringCchCopyW(_authMethod, ARRAYSIZE(_authMethod), otpRequired ? L"otp" : L"none");
        }
        if (FAILED(hr) || !allowed)
        {
            if (otpRequired)
            {
                _otpRequirementKnown = TRUE;
                _otpRequired = TRUE;
                ApplyOTPVisibility(TRUE);
            }
            if (_rgFieldStrings[SFI_OTP])
            {
                size_t len = lstrlen(_rgFieldStrings[SFI_OTP]);
                SecureZeroMemory(_rgFieldStrings[SFI_OTP], len * sizeof(*_rgFieldStrings[SFI_OTP]));
                CoTaskMemFree(_rgFieldStrings[SFI_OTP]);
                _rgFieldStrings[SFI_OTP] = nullptr;
                SHStrDupW(L"", &_rgFieldStrings[SFI_OTP]);
                if (_pCredProvCredentialEvents) _pCredProvCredentialEvents->SetFieldString(this, SFI_OTP, _rgFieldStrings[SFI_OTP]);
            }
            LocalFree(sid);
            WCHAR message[256] = {};
            if (challengeBlocked)
                StringCchCopyW(message, ARRAYSIZE(message), L"0 attempts remaining. RDP sign-in is blocked until 2FA is reset from console management.");
            else if (attemptsRemaining >= 0)
                StringCchPrintfW(message, ARRAYSIZE(message), L"Authenticator code is incorrect. %d attempts remaining before RDP sign-in is blocked.", attemptsRemaining);
            else if (FAILED(hr))
                StringCchCopyW(message, ARRAYSIZE(message), L"RDP-2FA could not verify the code. Your sign-in was not submitted; try again.");
            else
                StringCchCopyW(message, ARRAYSIZE(message), L"Authenticator code is invalid. Try again.");
            SHStrDupW(message, ppwszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }
    }
    LocalFree(sid);

    WCHAR machine[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD machineChars = ARRAYSIZE(machine);
    if (!GetComputerNameW(machine, &machineChars))
        return HRESULT_FROM_WIN32(GetLastError());

    WCHAR domain[256] = {};
    WCHAR username[512] = {};
    if (!SplitQualifiedName(_rgFieldStrings[SFI_USERNAME], machine, domain, ARRAYSIZE(domain), username, ARRAYSIZE(username)))
    {
        SHStrDupW(L"The Windows account name is invalid.", ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    PWSTR protectedPassword = nullptr;
    hr = ProtectIfNecessaryAndCopyPassword(_rgFieldStrings[SFI_PASSWORD], _cpus, &protectedPassword);
    if (SUCCEEDED(hr))
    {
        KERB_INTERACTIVE_UNLOCK_LOGON kiul;
        hr = KerbInteractiveUnlockLogonInit(domain, username, protectedPassword, _cpus, &kiul);
        if (SUCCEEDED(hr))
            hr = KerbInteractiveUnlockLogonPack(kiul, &pcpcs->rgbSerialization, &pcpcs->cbSerialization);
        if (SUCCEEDED(hr))
        {
            ULONG authPackage = 0;
            hr = RetrieveNegotiateAuthPackage(&authPackage);
            if (SUCCEEDED(hr))
            {
                pcpcs->ulAuthenticationPackage = authPackage;
                pcpcs->clsidCredentialProvider = CLSID_CSample;
                *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
            }
        }
        SecureZeroMemory(protectedPassword, lstrlen(protectedPassword) * sizeof(*protectedPassword));
        CoTaskMemFree(protectedPassword);
    }

    if (FAILED(hr))
    {
        CoTaskMemFree(pcpcs->rgbSerialization);
        ZeroMemory(pcpcs, sizeof(*pcpcs));
    }
    if (_rgFieldStrings[SFI_OTP])
    {
        size_t len = lstrlen(_rgFieldStrings[SFI_OTP]);
        SecureZeroMemory(_rgFieldStrings[SFI_OTP], len * sizeof(*_rgFieldStrings[SFI_OTP]));
        CoTaskMemFree(_rgFieldStrings[SFI_OTP]);
        _rgFieldStrings[SFI_OTP] = nullptr;
        SHStrDupW(L"", &_rgFieldStrings[SFI_OTP]);
    }
    TraceLoginStage(L"credential_serialization", serializationStarted, hr);
    return hr;
}
struct REPORT_RESULT_STATUS_INFO
{
    NTSTATUS ntsStatus;
    NTSTATUS ntsSubstatus;
    PWSTR     pwzMessage;
    CREDENTIAL_PROVIDER_STATUS_ICON cpsi;
};

static const REPORT_RESULT_STATUS_INFO s_rgLogonStatusInfo[] =
{
    { STATUS_LOGON_FAILURE, STATUS_SUCCESS, L"Incorrect password or username.", CPSI_ERROR, },
    { STATUS_ACCOUNT_RESTRICTION, STATUS_ACCOUNT_DISABLED, L"The account is disabled.", CPSI_WARNING },
};

// ReportResult is completely optional.  Its purpose is to allow a credential to customize the string
// and the icon displayed in the case of a logon failure.  For example, we have chosen to 
// customize the error shown in the case of bad username/password and in the case of the account
// being disabled.
HRESULT CSampleCredential::ReportResult(
    __in NTSTATUS ntsStatus, 
    __in NTSTATUS ntsSubstatus,
    __deref_out_opt PWSTR* ppwszOptionalStatusText, 
    __out CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon
    )
{
    *ppwszOptionalStatusText = NULL;
    *pcpsiOptionalStatusIcon = CPSI_NONE;

    BOOL remoteSession = IsRemoteSignIn();
    if (_rgFieldStrings[SFI_USERNAME] && (!remoteSession || wcscmp(_authMethod, L"none") != 0))
        (void)RecordWindowsLogonResult(_rgFieldStrings[SFI_USERNAME], _authMethod, !remoteSession, CurrentSessionId(),
                                       SUCCEEDED(HRESULT_FROM_NT(ntsStatus)));

    DWORD dwStatusInfo = (DWORD)-1;

    // Look for a match on status and substatus.
    for (DWORD i = 0; i < ARRAYSIZE(s_rgLogonStatusInfo); i++)
    {
        if (s_rgLogonStatusInfo[i].ntsStatus == ntsStatus && s_rgLogonStatusInfo[i].ntsSubstatus == ntsSubstatus)
        {
            dwStatusInfo = i;
            break;
        }
    }

    if ((DWORD)-1 != dwStatusInfo)
    {
        if (SUCCEEDED(SHStrDupW(s_rgLogonStatusInfo[dwStatusInfo].pwzMessage, ppwszOptionalStatusText)))
        {
            *pcpsiOptionalStatusIcon = s_rgLogonStatusInfo[dwStatusInfo].cpsi;
        }
    }

    // If we failed the logon, try to erase the password field.
    if (!SUCCEEDED(HRESULT_FROM_NT(ntsStatus)))
    {
        if (_pCredProvCredentialEvents)
        {
            _pCredProvCredentialEvents->SetFieldString(this, SFI_PASSWORD, L"");
        }
    }

    // Since NULL is a valid value for *ppwszOptionalStatusText and *pcpsiOptionalStatusIcon
    // this function can't fail.
    return S_OK;
}
