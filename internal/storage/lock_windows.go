//go:build windows

package storage

import "golang.org/x/sys/windows"

func LockEnrollment() (func(), error) {
	name, err := windows.UTF16PtrFromString(`Global\RDP2FAEnrollmentLock`)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		return nil, err
	}
	result, err := windows.WaitForSingleObject(handle, windows.INFINITE)
	if err != nil || (result != windows.WAIT_OBJECT_0 && result != windows.WAIT_ABANDONED) {
		windows.CloseHandle(handle)
		if err != nil {
			return nil, err
		}
		return nil, windows.ERROR_INVALID_HANDLE
	}
	return func() {
		_ = windows.ReleaseMutex(handle)
		_ = windows.CloseHandle(handle)
	}, nil
}
