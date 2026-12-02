package rdpauth

import (
	"errors"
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

func TestConsoleVerificationIsOptInPerAccount(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	secret, _ := totp.NewSecret()
	store := &memoryStore{record: &storage.Record{SID: "S-1-5-21-1", Secret: secret, Recovery: []storage.Recovery{{}, {}, {}}}}
	if enrolled, err := VerifyForConsole(store, store.record.SID, "", now, true); enrolled || err != nil {
		t.Fatalf("disabled console protection = %v, %v", enrolled, err)
	}
	store.record.ConsoleEnabled = true
	if enrolled, err := VerifyForConsole(store, store.record.SID, "", now, true); !enrolled || !errors.Is(err, totp.ErrInvalidCode) {
		t.Fatalf("enabled console protection = %v, %v", enrolled, err)
	}
}

func TestRequiresOTPIsReadOnlyAndHonorsConsoleOptIn(t *testing.T) {
	secret, _ := totp.NewSecret()
	store := &memoryStore{record: &storage.Record{
		SID: "S-1-5-21-1", Secret: secret, Recovery: []storage.Recovery{{}, {}, {}},
		OTPFailedAttempts: 2, OTPAttemptLimit: 4, LastAcceptedStep: 123, UpdatedAt: "before",
	}}
	original := *store.record
	if required, err := RequiresOTP(store, store.record.SID, false); err != nil || !required {
		t.Fatalf("RDP OTP requirement = %v, %v", required, err)
	}
	if required, err := RequiresOTP(store, store.record.SID, true); err != nil || required {
		t.Fatalf("console opt-out requirement = %v, %v", required, err)
	}
	store.record.ConsoleEnabled = true
	if required, err := RequiresOTP(store, store.record.SID, true); err != nil || !required {
		t.Fatalf("console opt-in requirement = %v, %v", required, err)
	}
	if store.record.OTPFailedAttempts != original.OTPFailedAttempts || store.record.LastAcceptedStep != original.LastAcceptedStep || store.record.UpdatedAt != original.UpdatedAt {
		t.Fatalf("read-only status modified enrollment: before %#v after %#v", original, *store.record)
	}
	store.record = nil
	if required, err := RequiresOTP(store, "S-1-5-21-1", false); err != nil || required {
		t.Fatalf("unenrolled requirement = %v, %v", required, err)
	}
}

func TestEnrollmentReminderDoesNotBlockPasswordSignIn(t *testing.T) {
	store := &memoryStore{record: &storage.Record{SID: "S-1-5-21-1", RequireEnrollment: true}}
	if required, err := RequiresOTP(store, store.record.SID, false); err != nil || required {
		t.Fatalf("OTP required for reminder-only account = %v, %v", required, err)
	}
	if required, err := RequiresOTP(store, store.record.SID, true); err != nil || required {
		t.Fatalf("console OTP required for reminder-only account = %v, %v", required, err)
	}
	if enrolled, err := VerifyForConsole(store, store.record.SID, "", time.Now(), false); enrolled || err != nil {
		t.Fatalf("RDP password pass-through = %v, %v", enrolled, err)
	}
	if enrolled, err := VerifyForConsole(store, store.record.SID, "", time.Now(), true); enrolled || err != nil {
		t.Fatalf("console password pass-through = %v, %v", enrolled, err)
	}
}

func TestAttemptsRemainingTracksOTPAndRecoveryIndependently(t *testing.T) {
	store := &memoryStore{record: &storage.Record{
		SID: "S-1-5-21-1", Secret: "secret", OTPAttemptLimit: 5, RecoveryAttemptLimit: 4,
		OTPFailedAttempts: 2, RecoveryFailedAttempts: 1,
	}}
	if left, err := AttemptsRemaining(store, store.record.SID, false); err != nil || left != 3 {
		t.Fatalf("OTP attempts remaining = %d, %v; want 3", left, err)
	}
	if left, err := AttemptsRemaining(store, store.record.SID, true); err != nil || left != 3 {
		t.Fatalf("recovery attempts remaining = %d, %v; want 3", left, err)
	}
	store.record.OTPBlocked = true
	if left, err := AttemptsRemaining(store, store.record.SID, false); err != nil || left != 0 {
		t.Fatalf("blocked OTP attempts remaining = %d, %v; want 0", left, err)
	}
	if left, err := AttemptsRemaining(store, store.record.SID, true); err != nil || left != 3 {
		t.Fatalf("OTP block affected recovery attempts remaining = %d, %v; want 3", left, err)
	}
}

func TestRecoveryClearsEnrollmentAndRateLimitsBadAnswers(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	recovery, err := enrollment.HashRecovery(
		[]string{"first_school", "first_pet", "birth_city"},
		[]string{"Example High", "Rex", "New York"},
	)
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{record: &storage.Record{SID: "S-1-5-21-1", Secret: "secret", Recovery: recovery}}
	for i := 0; i < FailureLimit-1; i++ {
		if err := Recover(store, store.record.SID, []string{"Wrong", "Rex", "New York"}, now); err == nil {
			t.Fatal("accepted incorrect answers")
		}
	}
	if err := Recover(store, store.record.SID, []string{"Wrong", "Rex", "New York"}, now); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("lockout error = %v", err)
	}
	if err := Recover(store, store.record.SID, []string{"Example High", "Rex", "New York"}, now); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("locked recovery = %v", err)
	}
	if err := Recover(store, store.record.SID, []string{"Example High", "Rex", "New York"}, now.Add(24*time.Hour)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("permanent recovery block = %v", err)
	}
	if !store.record.RecoveryBlocked {
		t.Fatal("recovery block was not persisted")
	}
	if err := store.Delete(store.record.SID); err != nil {
		t.Fatal(err)
	}
	if store.record != nil {
		t.Fatal("reset left enrollment in storage")
	}
}
func (m *memoryStore) Save(r storage.Record) error { m.record = &r; return nil }
func (m *memoryStore) Delete(string) error         { m.record = nil; return nil }

func TestVerifyAcceptsOneCodeAndRejectsReplay(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	secret, _ := totp.NewSecret()
	store := &memoryStore{record: &storage.Record{SID: "S-1-5-21-1", Secret: secret, Recovery: []storage.Recovery{{}, {}, {}}}}
	code, _ := totp.Code(secret, now)
	if enrolled, err := Verify(store, store.record.SID, code, now); err != nil || !enrolled {
		t.Fatalf("Verify() = %v, %v", enrolled, err)
	}
	if _, err := Verify(store, store.record.SID, code, now); !errors.Is(err, totp.ErrInvalidCode) {
		t.Fatalf("replay error = %v", err)
	}
}

func TestVerifyAllowsUnenrolledAccountAndLocksRepeatedFailures(t *testing.T) {
	store := &memoryStore{}
	if enrolled, err := Verify(store, "S-1-5-21-1", "000000", time.Now()); enrolled || err != nil {
		t.Fatalf("unenrolled Verify() = %v, %v", enrolled, err)
	}
	now := time.Unix(1_700_000_010, 0)
	secret, _ := totp.NewSecret()
	store.record = &storage.Record{SID: "S-1-5-21-1", Secret: secret, Recovery: []storage.Recovery{{}, {}, {}}}
	for i := 0; i < FailureLimit-1; i++ {
		if _, err := Verify(store, store.record.SID, "x", now); !errors.Is(err, totp.ErrInvalidCode) {
			t.Fatalf("failure %d error = %v", i+1, err)
		}
	}
	if _, err := Verify(store, store.record.SID, "x", now); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("lockout error = %v", err)
	}
	if _, err := Verify(store, store.record.SID, "x", now.Add(time.Minute)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("active lockout error = %v", err)
	}
}

func TestConfiguredOTPFailureLimitAndSeparateRecoveryLockout(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	recovery, err := enrollment.HashRecovery(
		[]string{"first_school", "first_pet", "birth_city"},
		[]string{"Example High", "Rex", "New York"},
	)
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{record: &storage.Record{SID: "S-1-5-21-1", Secret: "JBSWY3DPEHPK3PXP", Recovery: recovery, OTPAttemptLimit: 3, RecoveryAttemptLimit: 4}}
	for i := 0; i < 2; i++ {
		if _, err := Verify(store, store.record.SID, "bad", now); !errors.Is(err, totp.ErrInvalidCode) {
			t.Fatalf("OTP failure %d = %v", i+1, err)
		}
	}
	if _, err := Verify(store, store.record.SID, "bad", now); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("configured third OTP failure = %v", err)
	}
	if !store.record.OTPBlocked || store.record.RecoveryBlocked || store.record.OTPLockedUntil != "" || store.record.RecoveryLockedUntil != "" {
		t.Fatalf("lockouts not independent: %#v", store.record)
	}
	if err := Recover(store, store.record.SID, []string{"Example High", "Rex", "New York"}, now); err != nil {
		t.Fatalf("recovery should remain available during OTP lockout: %v", err)
	}
}

func TestLockoutStaysBlockedUntilEnrollmentResetAndConsoleBypassesIt(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{record: &storage.Record{SID: "S-1-5-21-1", Secret: secret, ConsoleEnabled: true, Recovery: []storage.Recovery{{}, {}, {}}, OTPAttemptLimit: 3}}
	for i := 0; i < 3; i++ {
		_, _ = Verify(store, store.record.SID, "bad", now)
	}
	if _, err := Verify(store, store.record.SID, "bad", now.Add(365*24*time.Hour)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("permanent lockout = %v", err)
	}
	code, _ := totp.Code(secret, now)
	if enrolled, err := VerifyForConsole(store, store.record.SID, code, now, true); !enrolled || err != nil {
		t.Fatalf("console while RDP blocked = %v, %v", enrolled, err)
	}
	if err := store.Delete(store.record.SID); err != nil {
		t.Fatal(err)
	}
	if enrolled, err := Verify(store, "S-1-5-21-1", "bad", now); enrolled || err != nil {
		t.Fatalf("after reset = %v, %v", enrolled, err)
	}
}

func TestRecoveryBlockDoesNotBlockAuthenticatorLogin(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := enrollment.HashRecovery([]string{"first_school", "first_pet", "birth_city"}, []string{"Example High", "Rex", "New York"})
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{record: &storage.Record{SID: "S-1-5-21-1", Secret: secret, Recovery: recovery, RecoveryAttemptLimit: 3}}
	for i := 0; i < 3; i++ {
		_ = Recover(store, store.record.SID, []string{"bad", "bad", "bad"}, now)
	}
	if !store.record.RecoveryBlocked {
		t.Fatal("recovery did not become permanently blocked")
	}
	code, err := totp.Code(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if enrolled, err := Verify(store, store.record.SID, code, now); !enrolled || err != nil {
		t.Fatalf("OTP after recovery block = %v, %v", enrolled, err)
	}
}

func TestConsoleAttemptsBypassRdpLockoutAndDoNotCountFailures(t *testing.T) {
	now := time.Unix(1_700_000_010, 0)
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	store := &memoryStore{record: &storage.Record{
		SID: "S-1-5-21-1", Secret: secret, ConsoleEnabled: true,
		Recovery: []storage.Recovery{{}, {}, {}}, OTPAttemptLimit: 3,
		OTPFailedAttempts: 2, OTPLockedUntil: now.Add(time.Minute).UTC().Format(time.RFC3339),
	}}
	for i := 0; i < 8; i++ {
		if enrolled, err := VerifyForConsole(store, store.record.SID, "bad", now, true); !enrolled || !errors.Is(err, totp.ErrInvalidCode) {
			t.Fatalf("console bad code %d = %v, %v", i+1, enrolled, err)
		}
	}
	if store.record.OTPFailedAttempts != 2 || store.record.OTPLockedUntil == "" {
		t.Fatalf("console failures modified RDP lockout state: %#v", store.record)
	}
	code, err := totp.Code(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if enrolled, err := VerifyForConsole(store, store.record.SID, code, now, true); !enrolled || err != nil {
		t.Fatalf("valid console code during RDP lockout = %v, %v", enrolled, err)
	}
}

func TestLegacySharedFailureStateMigratesToBothIndependentLockouts(t *testing.T) {
	record := storage.NormalizeRecord(storage.Record{SID: "S-1-5-21-1", Secret: "secret", FailedAttempts: 4, LockedUntil: "2025-01-01T00:00:00Z"})
	if record.OTPAttemptLimit != storage.DefaultRDPAttemptLimit || record.RecoveryAttemptLimit != storage.DefaultRDPAttemptLimit {
		t.Fatalf("migrated limits = %d/%d", record.OTPAttemptLimit, record.RecoveryAttemptLimit)
	}
	if record.OTPFailedAttempts != 4 || record.RecoveryFailedAttempts != 4 || record.OTPLockedUntil != "2025-01-01T00:00:00Z" || record.RecoveryLockedUntil != "2025-01-01T00:00:00Z" {
		t.Fatalf("migrated failure state = %#v", record)
	}
	if record.FailedAttempts != 0 || record.LockedUntil != "" {
		t.Fatalf("legacy fields were not cleared: %#v", record)
	}
}
