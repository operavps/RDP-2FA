package appstate

import (
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"rdp-2fa/internal/enrollment"
	"rdp-2fa/internal/storage"
	"rdp-2fa/internal/totp"
)

type memoryStore struct{ record *storage.Record }

func (m *memoryStore) Load(sid string) (storage.Record, error) {
	if m.record == nil {
		return storage.Record{}, os.ErrNotExist
	}
	if m.record.SID != sid {
		return storage.Record{}, errors.New("SID mismatch")
	}
	return *m.record, nil
}
func (m *memoryStore) Save(r storage.Record) error { m.record = &r; return nil }
func (m *memoryStore) Delete(string) error         { m.record = nil; return nil }

func TestEnrollmentRequiresTOTPAndThreeRecoveryAnswers(t *testing.T) {
	store := &memoryStore{}
	flow, err := New(store, "S-1-5-21-123", "alice")
	if err != nil {
		t.Fatal(err)
	}
	uri, migration, err := flow.Begin()
	if err != nil || migration {
		t.Fatalf("begin enrollment = %q, %v, %v", uri, migration, err)
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	secret := parsed.Query().Get("secret")
	if store.record != nil {
		t.Fatal("pending secret was persisted before verification")
	}
	now := time.Unix(1_700_000_010, 0)
	ids := []string{"first_school", "first_pet", "birth_city"}
	answers := []string{"Example High", "Rex", "New York"}
	if err := flow.Verify("000000", ids, answers, now); err == nil {
		t.Fatal("accepted incorrect setup code")
	}
	if store.record != nil {
		t.Fatal("incorrect code persisted enrollment")
	}
	code, err := totp.Code(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := flow.Verify(code, ids, answers, now); err != nil {
		t.Fatal(err)
	}
	if store.record == nil || store.record.SID != "S-1-5-21-123" || store.record.Secret != secret || len(store.record.Recovery) != 3 {
		t.Fatal("verified enrollment and recovery answers were not persisted")
	}
	enrolled, recoveryNeeded, err := flow.Status()
	if err != nil || !enrolled || recoveryNeeded {
		t.Fatalf("status = %v, %v, %v", enrolled, recoveryNeeded, err)
	}
	if _, _, err := flow.Begin(); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("second enrollment error = %v", err)
	}
}

func TestRequiredEnrollmentReminderPersistsUntilEnrollment(t *testing.T) {
	store := &memoryStore{}
	flow, err := New(store, "S-1-5-21-123", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := flow.SetEnrollmentRequired(true); err != nil {
		t.Fatal(err)
	}
	if required, err := flow.EnrollmentRequired(); err != nil || !required {
		t.Fatalf("reminder=%v err=%v", required, err)
	}
	if enrolled, _, err := flow.Status(); err != nil || enrolled {
		t.Fatalf("reminder must not count as enrollment: enrolled=%v err=%v", enrolled, err)
	}
	uri, migration, err := flow.Begin()
	if err != nil || migration || uri == "" {
		t.Fatalf("begin with reminder=%q migration=%v err=%v", uri, migration, err)
	}
	secret := mustSecretFromURI(t, uri)
	now := time.Unix(1_700_000_010, 0)
	code, err := totp.Code(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := flow.Verify(code, []string{"first_school", "first_pet", "birth_city"}, []string{"Example High", "Rex", "New York"}, now); err != nil {
		t.Fatal(err)
	}
	if store.record.RequireEnrollment {
		t.Fatal("successful enrollment did not clear reminder")
	}
	if err := flow.Remove(); err != nil {
		t.Fatal(err)
	}
	if store.record != nil {
		t.Fatal("disable did not delete enrollment")
	}
}

func mustSecretFromURI(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Query().Get("secret")
}

func TestLegacyEnrollmentRequiresCurrentCodeToAddRecovery(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{record: &storage.Record{SID: "S-1-5-21-123", Secret: secret, LastAcceptedStep: 1}}
	flow, err := New(store, "S-1-5-21-123", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if enrolled, needsRecovery, err := flow.Status(); err != nil || !enrolled || !needsRecovery {
		t.Fatalf("legacy status = %v, %v, %v", enrolled, needsRecovery, err)
	}
	uri, migration, err := flow.Begin()
	if err != nil || !migration || uri != "" {
		t.Fatalf("legacy migration begin = %q, %v, %v", uri, migration, err)
	}
	code, err := totp.Code(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := flow.Verify(code, []string{"first_school", "first_pet", "birth_city"}, []string{"Example High", "Rex", "New York"}, now); err != nil {
		t.Fatal(err)
	}
	if store.record.Secret != secret || len(store.record.Recovery) != 3 {
		t.Fatal("migration replaced TOTP secret or failed to store recovery answers")
	}
}

func TestSecuritySettingsPersistPerAccountAndValidateLimits(t *testing.T) {
	store := &memoryStore{record: &storage.Record{SID: "S-1-5-21-123", Secret: "secret", Recovery: []storage.Recovery{{}, {}, {}}}}
	flow, err := New(store, "S-1-5-21-123", "alice")
	if err != nil {
		t.Fatal(err)
	}
	settings, err := flow.SecuritySettings()
	if err != nil || settings.OTPAttemptLimit != storage.DefaultRDPAttemptLimit || settings.RecoveryAttemptLimit != storage.DefaultRDPAttemptLimit {
		t.Fatalf("default security settings = %#v, %v", settings, err)
	}
	if err := flow.SetSecuritySettings(true, 3, 8); err != nil {
		t.Fatal(err)
	}
	settings, err = flow.SecuritySettings()
	if err != nil || !settings.ConsoleEnabled || settings.OTPAttemptLimit != 3 || settings.RecoveryAttemptLimit != 8 {
		t.Fatalf("saved security settings = %#v, %v", settings, err)
	}
	if err := flow.SetSecuritySettings(false, 2, 8); err == nil {
		t.Fatal("accepted a failure limit below the supported range")
	}
}

func TestUpdateRecoveryDoesNotRequireAuthenticatorCode(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	record := &storage.Record{SID: "S-1-5-21-123", Secret: secret, ConsoleEnabled: true, OTPAttemptLimit: 7, RecoveryAttemptLimit: 9, Recovery: []storage.Recovery{{}, {}, {}}}
	store := &memoryStore{record: record}
	flow, err := New(store, record.SID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"first_school", "first_pet", "birth_city"}
	answers := []string{"Example High", "Rex", "New York"}
	if err := flow.UpdateRecovery(ids, answers, now); err != nil {
		t.Fatal(err)
	}
	if store.record.LastAcceptedStep != 0 || !store.record.ConsoleEnabled || store.record.OTPAttemptLimit != 7 || store.record.RecoveryAttemptLimit != 9 {
		t.Fatalf("recovery update did not preserve account state: %#v", store.record)
	}
	if err := flow.UpdateRecovery(ids, answers, now.Add(time.Second)); err != nil {
		t.Fatalf("second recovery update required OTP: %v", err)
	}
	if err := enrollment.VerifyStoredRecovery(*store.record, answers); err != nil {
		t.Fatalf("updated answer hashes do not verify: %v", err)
	}
}

func TestConsoleAndRDPAttemptSettingsCanBeUpdatedIndependently(t *testing.T) {
	record := &storage.Record{SID: "S-1-5-21-123", Secret: "secret", ConsoleEnabled: true, Recovery: []storage.Recovery{{}, {}, {}}}
	store := &memoryStore{record: record}
	flow, err := New(store, record.SID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := flow.SetRDPAttemptLimits(3, 8); err != nil {
		t.Fatal(err)
	}
	settings, err := flow.SecuritySettings()
	if err != nil || !settings.ConsoleEnabled || settings.OTPAttemptLimit != 3 || settings.RecoveryAttemptLimit != 8 {
		t.Fatalf("RDP limit update changed console setting or failed to persist: %#v, %v", settings, err)
	}
	if err := flow.SetConsoleEnabled(false); err != nil {
		t.Fatal(err)
	}
	settings, err = flow.SecuritySettings()
	if err != nil || settings.ConsoleEnabled || settings.OTPAttemptLimit != 3 || settings.RecoveryAttemptLimit != 8 {
		t.Fatalf("console update changed RDP limits or failed to persist: %#v, %v", settings, err)
	}
}

func TestRecoveryClearsEnrollmentAfterAllAnswersMatch(t *testing.T) {
	flowStore := &memoryStore{}
	flow, err := New(flowStore, "S-1-5-21-123", "alice")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_010, 0)
	uri, _, err := flow.Begin()
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(uri)
	code, _ := totp.Code(parsed.Query().Get("secret"), now)
	answers := []string{"Example High", "Rex", "New York"}
	if err := flow.Verify(code, []string{"first_school", "first_pet", "birth_city"}, answers, now); err != nil {
		t.Fatal(err)
	}
	if err := CompleteRecovery(flowStore, "S-1-5-21-123", []string{"Example High", "Wrong", "New York"}); err == nil {
		t.Fatal("accepted incorrect recovery answers")
	}
	if flowStore.record == nil {
		t.Fatal("failed recovery deleted enrollment")
	}
	if err := CompleteRecovery(flowStore, "S-1-5-21-123", answers); err != nil {
		t.Fatal(err)
	}
	if flowStore.record != nil {
		t.Fatal("successful recovery did not clear TOTP and recovery records")
	}
}

func TestAuthenticatorCanBeReplacedAndRemovedWithoutCode(t *testing.T) {
	store := &memoryStore{}
	flow, err := New(store, "S-1-5-21-123", "alice")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_010, 0)
	uri, _, err := flow.Begin()
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(uri)
	oldSecret := parsed.Query().Get("secret")
	oldCode, _ := totp.Code(oldSecret, now)
	answers := []string{"Example High", "Rex", "New York"}
	ids := []string{"first_school", "first_pet", "birth_city"}
	if err := flow.Verify(oldCode, ids, answers, now); err != nil {
		t.Fatal(err)
	}
	if err := flow.SetConsoleEnabled(true); err != nil {
		t.Fatal(err)
	}

	replaceAt := now.Add(30 * time.Second)
	oldCode, _ = totp.Code(oldSecret, replaceAt)
	newURI, err := flow.BeginReplacement(oldCode, replaceAt)
	if err != nil {
		t.Fatal(err)
	}
	newParsed, _ := url.Parse(newURI)
	newSecret := newParsed.Query().Get("secret")
	newCode, _ := totp.Code(newSecret, replaceAt)
	if err := flow.Verify(newCode, ids, answers, replaceAt); err != nil {
		t.Fatal(err)
	}
	if store.record.Secret != newSecret || !store.record.ConsoleEnabled {
		t.Fatal("replacement secret was not saved")
	}

	if err := flow.SetConsoleEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := flow.Remove(); err != nil {
		t.Fatal(err)
	}
	if store.record != nil {
		t.Fatal("successful removal left the enrollment in storage")
	}
}
