package storage

import (
	"errors"
	"os"
	"testing"
)

type testStore map[string]Record

func (s testStore) Load(sid string) (Record, error) {
	r, ok := s[sid]
	if !ok {
		return Record{}, os.ErrNotExist
	}
	return r, nil
}
func (s testStore) Save(r Record) error     { s[r.SID] = r; return nil }
func (s testStore) Delete(sid string) error { delete(s, sid); return nil }

func TestMigrateRecordsPreservesExistingAndConsoleSetting(t *testing.T) {
	old := testStore{"S-1": {SID: "S-1", Secret: "legacy-secret", ConsoleEnabled: true, OTPBlocked: true, RecoveryFailedAttempts: 2}}
	current := testStore{"S-2": {SID: "S-2", Secret: "current-secret"}}
	if err := MigrateRecords(old, current, []string{"S-1", "S-2", "S-3"}); err != nil {
		t.Fatal(err)
	}
	if got := current["S-1"]; got.Secret != "legacy-secret" || !got.ConsoleEnabled || !got.OTPBlocked || got.RecoveryFailedAttempts != 2 {
		t.Fatalf("migrated record = %#v", got)
	}
	if got := current["S-2"].Secret; got != "current-secret" {
		t.Fatalf("existing destination overwritten: %q", got)
	}
	if _, err := old.Load("S-1"); err != nil {
		t.Fatal("migration removed legacy source", err)
	}
}

type failingStore struct {
	testStore
	saveErr error
}

func (s failingStore) Save(r Record) error { return s.saveErr }

func TestMigrateRecordsReturnsDestinationFailure(t *testing.T) {
	errWant := errors.New("write failed")
	if err := MigrateRecords(testStore{"S-1": {SID: "S-1"}}, failingStore{testStore: testStore{}, saveErr: errWant}, []string{"S-1"}); !errors.Is(err, errWant) {
		t.Fatalf("migration error = %v", err)
	}
}

func TestNormalizeLegacyRecordPreservesAttemptsAndSetsIndependentDefaults(t *testing.T) {
	legacy := Record{SID: "S-1", FailedAttempts: 2, LockedUntil: "2025-01-01T00:00:00Z"}
	got := NormalizeRecord(legacy)
	if got.OTPAttemptLimit != DefaultRDPAttemptLimit || got.RecoveryAttemptLimit != DefaultRDPAttemptLimit {
		t.Fatalf("default limits = %d/%d", got.OTPAttemptLimit, got.RecoveryAttemptLimit)
	}
	if got.OTPFailedAttempts != 2 || got.RecoveryFailedAttempts != 2 || got.OTPLockedUntil != legacy.LockedUntil || got.RecoveryLockedUntil != legacy.LockedUntil {
		t.Fatalf("legacy state not preserved in both tracks: %#v", got)
	}
	if got.FailedAttempts != 0 || got.LockedUntil != "" {
		t.Fatalf("legacy properties were not cleared: %#v", got)
	}
}

func TestNormalizePreservesPermanentIndependentBlocks(t *testing.T) {
	got := NormalizeRecord(Record{SID: "S-1", OTPBlocked: true, OTPAttemptLimit: 5, RecoveryAttemptLimit: 5, RecoveryFailedAttempts: 2})
	if !got.OTPBlocked || got.RecoveryBlocked || got.RecoveryFailedAttempts != 2 {
		t.Fatalf("normalized permanent lockouts = %#v", got)
	}
}
