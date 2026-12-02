#include <windows.h>
#include <new>
#include "CredentialProviderFilter.h"
#include "session.h"
#include "rdp_auth.h"

HRESULT CRDP2FAFilter::Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD,
                                GUID* providerIds, BOOL* allow, DWORD count)
{
    if ((scenario != CPUS_LOGON && scenario != CPUS_UNLOCK_WORKSTATION) || !providerIds || !allow)
        return S_OK;
    BOOL remote = IsCurrentSessionRemoteDesktop();
    BOOL protectionActive = FALSE;
    if (!IsRDP2FAServiceRunning())
    {
        for (DWORD i = 0; i < count; ++i)
            if (IsEqualGUID(providerIds[i], CLSID_CSample)) allow[i] = FALSE;
        return S_OK;
    }
    if (remote)
    {
        // An unreadable enrollment inventory fails closed while the service is
        // running. A confirmed empty inventory restores ordinary Windows login.
        HRESULT status = RDPProtectionActive(&protectionActive);
        if (FAILED(status)) protectionActive = TRUE;
    }
    else
    {
        protectionActive = ConsoleProtectionActive();
    }
    if (!protectionActive)
    {
        for (DWORD i = 0; i < count; ++i)
            if (IsEqualGUID(providerIds[i], CLSID_CSample)) allow[i] = FALSE;
        return S_OK;
    }

    BOOL ownProviderPresent = FALSE;
    for (DWORD i = 0; i < count; ++i)
        ownProviderPresent |= IsEqualGUID(providerIds[i], CLSID_CSample);

    // Avoid taking every sign-in tile away if the provider was not registered
    // correctly. The installer verifies both classes before enabling the filter.
    if (!ownProviderPresent)
        return S_OK;

    for (DWORD i = 0; i < count; ++i)
        allow[i] = IsEqualGUID(providerIds[i], CLSID_CSample);
    return S_OK;
}

HRESULT CRDP2FAFilter::UpdateRemoteCredential(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* input,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* output)
{
    if (!input || !output)
        return E_INVALIDARG;
    ZeroMemory(output, sizeof(*output));
    // LogonUI calls UpdateRemoteCredential specifically for credentials supplied
    // by a remote client. Do not re-detect the session here: the WTS protocol
    // information can be unavailable during early RDP logon, even though this
    // callback is already carrying the client's serialized credentials.
    if (input->cbSerialization == 0 || !input->rgbSerialization)
        return E_NOTIMPL;

    BOOL active = FALSE;
    if (!IsRDP2FAServiceRunning())
        active = FALSE;
    else if (FAILED(RDPProtectionActive(&active)))
        active = TRUE; // Fail closed when the running service cannot report state.

    // With protection globally inactive, leave the remote serialization bound
    // to its original Windows provider and let the normal sign-in path handle it.
    if (!active)
    {
        BYTE* copy = static_cast<BYTE*>(CoTaskMemAlloc(input->cbSerialization));
        if (!copy) return E_OUTOFMEMORY;
        CopyMemory(copy, input->rgbSerialization, input->cbSerialization);
        *output = *input;
        output->rgbSerialization = copy;
        return S_OK;
    }

    BYTE* copy = static_cast<BYTE*>(CoTaskMemAlloc(input->cbSerialization));
    if (!copy)
        return E_OUTOFMEMORY;
    CopyMemory(copy, input->rgbSerialization, input->cbSerialization);
    output->ulAuthenticationPackage = input->ulAuthenticationPackage;
    output->clsidCredentialProvider = CLSID_CSample;
    output->cbSerialization = input->cbSerialization;
    output->rgbSerialization = copy;
    return S_OK;
}

HRESULT CRDP2FAFilter_CreateInstance(REFIID riid, void** object)
{
    if (!object)
        return E_POINTER;
    *object = nullptr;
    CRDP2FAFilter* filter = new (std::nothrow) CRDP2FAFilter();
    if (!filter)
        return E_OUTOFMEMORY;
    HRESULT hr = filter->QueryInterface(riid, object);
    filter->Release();
    return hr;
}
