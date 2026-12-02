package coreapi

import (
	"errors"
	"os"
	"testing"
	"time"

	"rdp-2fa/internal/enrollment"
	"rdp-2fa/internal/storage"
	"rdp-2fa/internal/totp"
)

type memoryStore struct{ records map[string]storage.Record }

func (s *memoryStore) Load(sid string) (storage.Record, error) {
	r, ok := s.records[sid]
	if !ok {
		return storage.Record{}, os.ErrNotExist
	}
	return r, nil
}
func (s *memoryStore) Save(r storage.Record) error {
	s.records[r.SID] = r
	return nil
}
func (s *memoryStore) Delete(sid string) error {
	delete(s.records, sid)
	return nil
}

func completeTestEnrollment(t *testing.T, processor *Processor, sid, account string) {
	t.Helper()
	setup, err := processor.Handle(sid, account, Request{Operation: "begin"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	code, err := totp.Code(setup.ManualSecret, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = processor.Handle(sid, account, Request{Operation: "verify", Code: code,
		QuestionIDs: []string{"first_school", "first_pet", "birth_city"}, Answers: []string{"Example School", "Rex", "Example City"}})
	if err != nil {
		t.Fatal(err)
	}
}

func TestEnrollmentDraftSurvivesHelperRequests(t *testing.T) {
	processor := New(&memoryStore{records: make(map[string]storage.Record)})
	if _, err := processor.Handle("S-1-5-21-1", "server\\alice", Request{Operation: "begin"}); err != nil {
		t.Fatal(err)
	}
	_, err := processor.Handle("S-1-5-21-1", "server\\alice", Request{Operation: "verify", Code: "000000"})
	if !errors.Is(err, totp.ErrInvalidCode) {
		t.Fatalf("verify after begin = %v, want an invalid-code response from the saved draft", err)
	}
}

func TestConsoleSettingIsPerAccountAndReturnedInStatus(t *testing.T) {
	store := &memoryStore{records: map[string]storage.Record{"S-1-5-21-1": {SID: "S-1-5-21-1", Secret: "secret", Recovery: []storage.Recovery{{Question: "first_school"}, {Question: "first_pet"}, {Question: "birth_city"}}}}}
	processor := New(store)
	status, err := processor.Handle("S-1-5-21-1", "server\\alice", Request{Operation: "status"})
	if err != nil || status.ConsoleEnabled {
		t.Fatalf("initial console status = %#v, %v", status, err)
	}
	if _, err := processor.Handle("S-1-5-21-1", "server\\alice", Request{Operation: "set_console", ConsoleEnabled: true}); err != nil {
		t.Fatal(err)
	}
	status, err = processor.Handle("S-1-5-21-1", "server\\alice", Request{Operation: "status"})
	if err != nil || !status.ConsoleEnabled {
		t.Fatalf("saved console status = %#v, %v", status, err)
	}
	if store.records["S-1-5-21-1"].SID != "S-1-5-21-1" {
		t.Fatal("account identity changed")
	}
}

func TestStatusReturnsAccountAndDefaultThenConfiguredLimits(t *testing.T) {
	store := &memoryStore{records: make(map[string]storage.Record)}
	processor := New(store)
	status, err := processor.Handle("S-1-5-21-1", "SERVER\\alice", Request{Operation: "status"})
	if err != nil || status.Account != "SERVER\\alice" || status.OTPAttemptLimit != storage.DefaultRDPAttemptLimit || status.RecoveryAttemptLimit != storage.DefaultRDPAttemptLimit {
		t.Fatalf("initial status = %#v, %v", status, err)
	}
	store.records["S-1-5-21-1"] = storage.Record{SID: "S-1-5-21-1", Secret: "secret", Recovery: []storage.Recovery{{Question: "first_school"}, {Question: "first_pet"}, {Question: "birth_city"}}}
	if _, err := processor.Handle("S-1-5-21-1", "SERVER\\alice", Request{Operation: "set_security", ConsoleEnabled: true, OTPAttemptLimit: 3, RecoveryAttemptLimit: 9}); err != nil {
		t.Fatal(err)
	}
	status, err = processor.Handle("S-1-5-21-1", "SERVER\\alice", Request{Operation: "status"})
	if err != nil || !status.ConsoleEnabled || status.OTPAttemptLimit != 3 || status.RecoveryAttemptLimit != 9 {
		t.Fatalf("configured status = %#v, %v", status, err)
	}
}

func TestLimitSettingsOperationPreservesConsoleSetting(t *testing.T) {
	store := &memoryStore{records: map[string]storage.Record{
		"S-1-5-21-1": {SID: "S-1-5-21-1", Secret: "secret", ConsoleEnabled: true, Recovery: []storage.Recovery{{Question: "first_school"}, {Question: "first_pet"}, {Question: "birth_city"}}},
	}}
	processor := New(store)
	if _, err := processor.Handle("S-1-5-21-1", "SERVER\\alice", Request{Operation: "set_limits", OTPAttemptLimit: 4, RecoveryAttemptLimit: 8}); err != nil {
		t.Fatal(err)
	}
	status, err := processor.Handle("S-1-5-21-1", "SERVER\\alice", Request{Operation: "status"})
	if err != nil || !status.ConsoleEnabled || status.OTPAttemptLimit != 4 || status.RecoveryAttemptLimit != 8 {
		t.Fatalf("independent attempt limit update = %#v, %v", status, err)
	}
}

func TestRecoveryUpdateOperationDoesNotRequireCode(t *testing.T) {
	store := &memoryStore{records: map[string]storage.Record{
		"S-1-5-21-1": {SID: "S-1-5-21-1", Secret: "existing secret", Recovery: []storage.Recovery{{Question: "first_school"}, {Question: "first_pet"}, {Question: "birth_city"}}},
	}}
	processor := New(store)
	answers := []string{"Example High", "Rex", "New York"}
	_, err := processor.Handle("S-1-5-21-1", "SERVER\\alice", Request{
		Operation:   "update_recovery",
		QuestionIDs: []string{"first_school", "first_pet", "birth_city"},
		Answers:     answers,
	})
	if err != nil {
		t.Fatalf("OTP-free recovery update = %v", err)
	}
	if err := enrollment.VerifyStoredRecovery(store.records["S-1-5-21-1"], answers); err != nil {
		t.Fatalf("saved recovery hashes did not verify: %v", err)
	}
}

func TestBeginReturnsManualSecretAlongsideExistingQRCode(t *testing.T) {
	processor := New(&memoryStore{records: make(map[string]storage.Record)})
	result, err := processor.Handle("S-1-5-21-1", "SERVER\\alice", Request{Operation: "begin"})
	if err != nil {
		t.Fatal(err)
	}
	if result.ManualSecret == "" || result.QR == "" {
		t.Fatal("setup response omitted QR or manual secret")
	}
}
