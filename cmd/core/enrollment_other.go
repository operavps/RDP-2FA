//go:build !windows

package main

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"

	"rdp-2fa/internal/coreapi"
	"rdp-2fa/internal/storage"
)

func handle(req request) (response, error) {
	if req.Operation == "verify_login" || req.Operation == "login_status" || req.Operation == "recover_login" || req.Operation == "recovery_questions_login" || req.Operation == "console_protection_active" || req.Operation == "rdp_protection_active" {
		return verifyLogin(req.SID, req.Code)
	}
	current, err := user.Current()
	if err != nil {
		return response{}, err
	}
	root, err := os.UserCacheDir()
	if err != nil {
		return response{}, err
	}
	store, err := storage.NewProtectedFileStore(filepath.Join(root, "RDP-2FA", "Data"))
	if err != nil {
		return response{}, err
	}
	if current.Uid == "" {
		return response{}, errors.New("current user ID is unavailable")
	}
	return coreapi.New(store).Handle(current.Uid, current.Username, req)
}
