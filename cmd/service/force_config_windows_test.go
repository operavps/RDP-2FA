//go:build windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestForcePasswordConfigAtomicClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "RDP-2FA.exe.config")
	original := []byte(`<?xml version="1.0"?><configuration><configSections/><force><change password="true" /></force><runtime/></configuration>`)
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	active, err := readForcePasswordChangeAt(path)
	if err != nil || !active {
		t.Fatalf("readForcePasswordChangeAt() = %v, %v; want true, nil", active, err)
	}
	if err := clearForcePasswordChangeAt(path); err != nil {
		t.Fatal(err)
	}
	active, err = readForcePasswordChangeAt(path)
	if err != nil || active {
		t.Fatalf("after clear, readForcePasswordChangeAt() = %v, %v; want false, nil", active, err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(updated) == string(original) || !bytes.Contains(updated, []byte(`password="false"`)) {
		t.Fatalf("config was not replaced with a false force flag: %s", updated)
	}
}
