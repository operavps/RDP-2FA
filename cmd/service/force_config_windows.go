//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"rdp-2fa/internal/forceconfig"
)

var forcePasswordConfigMu sync.Mutex
var moveFileExW = windows.NewLazySystemDLL("kernel32.dll").NewProc("MoveFileExW")
var waitNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")

const moveFileReplaceExisting = 0x1
const moveFileWriteThrough = 0x8

func forcePasswordConfigPath() (string, error) {
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(executable), "RDP-2FA.exe.config"), nil
}

func readForcePasswordChange() (bool, error) {
	forcePasswordConfigMu.Lock()
	defer forcePasswordConfigMu.Unlock()
	path, err := forcePasswordConfigPath()
	if err != nil {
		return false, err
	}
	return readForcePasswordChangeAt(path)
}

func readForcePasswordChangeAt(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	return forceconfig.Enabled(data)
}

func clearForcePasswordChange() error {
	forcePasswordConfigMu.Lock()
	defer forcePasswordConfigMu.Unlock()
	path, err := forcePasswordConfigPath()
	if err != nil {
		return err
	}
	return clearForcePasswordChangeAt(path)
}

func clearForcePasswordChangeAt(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	updated, changed, err := forceconfig.Disable(data)
	if err != nil || !changed {
		return err
	}
	dir := filepath.Dir(path)
	temporary, err := os.CreateTemp(dir, ".RDP-2FA-config-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temporary.Name()
	defer os.Remove(tempPath)
	if _, err = temporary.Write(updated); err != nil {
		_ = temporary.Close()
		return err
	}
	if err = temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err = temporary.Close(); err != nil {
		return err
	}
	from, err := windows.UTF16PtrFromString(tempPath)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	result, _, callErr := moveFileExW.Call(
		uintptr(unsafe.Pointer(from)),
		uintptr(unsafe.Pointer(to)),
		moveFileReplaceExisting|moveFileWriteThrough,
	)
	if result == 0 {
		if callErr != syscall.Errno(0) {
			return callErr
		}
		return errors.New("could not atomically update RDP-2FA.exe.config")
	}
	return nil
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
