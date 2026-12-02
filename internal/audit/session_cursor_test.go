package audit

import "testing"

func TestSessionCursorRoundTrip(t *testing.T) {
	root := t.TempDir()
	if _, exists, err := LoadSessionCursor(root); err != nil || exists {
		t.Fatalf("initial session cursor: exists=%v err=%v", exists, err)
	}
	if err := SaveSessionCursor(root, 630); err != nil {
		t.Fatal(err)
	}
	got, exists, err := LoadSessionCursor(root)
	if err != nil || !exists || got != 630 {
		t.Fatalf("session cursor = %d, exists=%v, err=%v", got, exists, err)
	}
}
