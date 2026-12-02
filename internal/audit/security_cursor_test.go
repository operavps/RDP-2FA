package audit

import (
	"path/filepath"
	"testing"
)

func TestSecurityCursorRoundTrip(t *testing.T) {
	root := t.TempDir()
	if _, exists, err := LoadSecurityCursor(root); err != nil || exists {
		t.Fatalf("initial cursor: exists=%v err=%v", exists, err)
	}
	if err := SaveSecurityCursor(root, 123456); err != nil {
		t.Fatal(err)
	}
	got, exists, err := LoadSecurityCursor(root)
	if err != nil || !exists || got != 123456 {
		t.Fatalf("cursor = %d, exists=%v, err=%v", got, exists, err)
	}
	if _, err := filepath.Abs(filepath.Join(root, "RDP-2FA", "Logs", "security-event-cursor.json")); err != nil {
		t.Fatal(err)
	}
}
