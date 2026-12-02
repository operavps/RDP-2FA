#pragma once

#include <credentialprovider.h>
#include <shlwapi.h>
#include "Dll.h"
#include "guid.h"

class CRDP2FAFilter : public ICredentialProviderFilter
{
public:
    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&_refs); }
    IFACEMETHODIMP_(ULONG) Release()
    {
        LONG refs = InterlockedDecrement(&_refs);
        if (!refs) delete this;
        return refs;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** object)
    {
        static const QITAB table[] = { QITABENT(CRDP2FAFilter, ICredentialProviderFilter), { 0 } };
        return QISearch(this, table, riid, object);
    }

    IFACEMETHODIMP Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD flags,
                          GUID* providerIds, BOOL* allow, DWORD count);
    IFACEMETHODIMP UpdateRemoteCredential(
        const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* input,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* output);

    CRDP2FAFilter() : _refs(1) { DllAddRef(); }
    ~CRDP2FAFilter() { DllRelease(); }

private:
    LONG _refs;
};

HRESULT CRDP2FAFilter_CreateInstance(REFIID riid, void** object);
