package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type sessionCursor struct {
	RecordID uint64 `json:"record_id"`
}

func sessionCursorPath(root string) string {
	return filepath.Join(root, "RDP-2FA", "Logs", "rdp-session-event-cursor.json")
}

func LoadSessionCursor(root string) (recordID uint64, exists bool, err error) {
	data, err := os.ReadFile(sessionCursorPath(root))
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	var cursor sessionCursor
	if err := json.Unmarshal(data, &cursor); err != nil {
		return 0, false, err
	}
	return cursor.RecordID, true, nil
}

func SaveSessionCursor(root string, recordID uint64) error {
	dir := filepath.Dir(sessionCursorPath(root))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := secureDirectory(dir); err != nil {
		return err
	}
	data, err := json.Marshal(sessionCursor{RecordID: recordID})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "session-cursor-*.tmp")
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
	if err = replaceFile(tmp, sessionCursorPath(root)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
