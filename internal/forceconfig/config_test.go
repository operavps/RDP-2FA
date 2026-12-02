package forceconfig

import (
	"bytes"
	"testing"
)

func TestEnabledAndDisablePreserveConfiguration(t *testing.T) {
	input := []byte(`<?xml version="1.0"?><configuration><startup/><force><change password='true' /></force><runtime/></configuration>`)
	enabled, err := Enabled(input)
	if err != nil || !enabled {
		t.Fatalf("Enabled() = %v, %v; want true, nil", enabled, err)
	}
	updated, changed, err := Disable(input)
	if err != nil || !changed {
		t.Fatalf("Disable() changed=%v, err=%v; want true, nil", changed, err)
	}
	if !bytes.Contains(updated, []byte(`password='false'`)) || !bytes.Contains(updated, []byte(`<runtime/>`)) {
		t.Fatalf("Disable() did not preserve the config structure: %s", updated)
	}
	enabled, err = Enabled(updated)
	if err != nil || enabled {
		t.Fatalf("Enabled(updated) = %v, %v; want false, nil", enabled, err)
	}
}

func TestMissingForceSectionMeansDisabled(t *testing.T) {
	enabled, err := Enabled([]byte(`<configuration><runtime/></configuration>`))
	if err != nil || enabled {
		t.Fatalf("Enabled() = %v, %v; want false, nil", enabled, err)
	}
}

func TestInvalidConfigFailsClosed(t *testing.T) {
	if _, err := Enabled([]byte(`<configuration><force>`)); err == nil {
		t.Fatal("Enabled() accepted malformed XML")
	}
	if _, err := Enabled([]byte(`<configuration><force><change /></force></configuration>`)); err == nil {
		t.Fatal("Enabled() accepted a force change element without the password attribute")
	}
}
