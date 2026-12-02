package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type securityCursor struct {
	RecordID uint64 `json:"record_id"`
}

func securityCursorPath(root string) string {
	return filepath.Join(root, "RDP-2FA", "Logs", "security-event-cursor.json")
}

// LoadSecurityCursor returns exists=false on the first service start so the
// collector can baseline at the current end of the Security channel.
func LoadSecurityCursor(root string) (recordID uint64, exists bool, err error) {
	data, err := os.ReadFile(securityCursorPath(root))
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var cursor securityCursor
	if err := json.Unmarshal(data, &cursor); err != nil {
		return 0, false, err
	}
	return cursor.RecordID, true, nil
}

// SaveSecurityCursor atomically persists the last consumed Windows Security
// event record ID inside the same SYSTEM/Administrators-protected log folder.
func SaveSecurityCursor(root string, recordID uint64) error {
	dir := filepath.Dir(securityCursorPath(root))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := secureDirectory(dir); err != nil {
		return err
	}
	data, err := json.Marshal(securityCursor{RecordID: recordID})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "security-cursor-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err = replaceFile(tmp, securityCursorPath(root)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
