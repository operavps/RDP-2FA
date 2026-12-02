// Package appstate contains the local enrollment and recovery workflow.
package appstate

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"rdp-2fa/internal/enrollment"
	"rdp-2fa/internal/storage"
	"rdp-2fa/internal/totp"
)

const (
	Issuer           = "RDP-2FA"
	FailureLimit     = 5
	FailureLockout   = 5 * time.Minute
	enrollmentWindow = 1
)

var (
	ErrAlreadyEnrolled = errors.New("this Windows account is already enrolled")
	ErrNoEnrollment    = errors.New("start enrollment before verifying a code")
	ErrRateLimited     = errors.New("too many incorrect codes; try again later")
)

type Workflow struct {
	mu          sync.Mutex
	store       storage.Store
	sid         string
	account     string
	pending     string
	migrating   bool
	failures    int
	lockedUntil time.Time
}

func New(store storage.Store, sid, account string) (*Workflow, error) {
	if store == nil || sid == "" || account == "" {
		return nil, errors.New("storage, Windows SID, and account name are required")
	}
	return &Workflow{store: store, sid: sid, account: account}, nil
}

// Status reports whether TOTP exists and whether the recovery answers must be
// added before this enrollment is considered ready for enforcement.
func (w *Workflow) Status() (enrolled, recoveryNeeded bool, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if errors.Is(err, os.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if r.Secret == "" {
		return false, false, nil
	}
	return true, len(r.Recovery) != 3, nil
}

// EnrollmentRequired reports the administrator-set reminder for an unenrolled
// account. It is preserved during pending setup and cleared on enrollment.
func (w *Workflow) EnrollmentRequired() (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return r.RequireEnrollment && r.Secret == "", nil
}

// SetEnrollmentRequired records a reminder without creating an authenticator.
func (w *Workflow) SetEnrollmentRequired(required bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if errors.Is(err, os.ErrNotExist) {
		if !required {
			return nil
		}
		r = storage.Record{SID: w.sid}
	} else if err != nil {
		return err
	}
	if required && r.Secret != "" {
		return errors.New("this account is already enrolled in 2FA")
	}
	r.RequireEnrollment = required
	r.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return w.store.Save(r)
}

func (w *Workflow) ConfiguredRecoveryQuestions() ([]enrollment.RecoveryQuestion, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if len(r.Recovery) != 3 {
		return nil, nil
	}
	return enrollment.RecoveryQuestionsFor(r)
}

func (w *Workflow) ConsoleEnabled() (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	r = storage.NormalizeRecord(r)
	return r.ConsoleEnabled, nil
}

type SecuritySettings struct {
	ConsoleEnabled       bool
	OTPAttemptLimit      int
	RecoveryAttemptLimit int
}

func (w *Workflow) SecuritySettings() (SecuritySettings, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SecuritySettings{OTPAttemptLimit: storage.DefaultRDPAttemptLimit, RecoveryAttemptLimit: storage.DefaultRDPAttemptLimit}, nil
		}
		return SecuritySettings{}, err
	}
	r = storage.NormalizeRecord(r)
	return SecuritySettings{ConsoleEnabled: r.ConsoleEnabled, OTPAttemptLimit: r.OTPAttemptLimit, RecoveryAttemptLimit: r.RecoveryAttemptLimit}, nil
}

func (w *Workflow) SetSecuritySettings(consoleEnabled bool, otpLimit, recoveryLimit int) error {
	if otpLimit < storage.MinRDPAttemptLimit || otpLimit > storage.MaxRDPAttemptLimit || recoveryLimit < storage.MinRDPAttemptLimit || recoveryLimit > storage.MaxRDPAttemptLimit {
		return errors.New("RDP attempt limits must be between 3 and 10")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if err != nil {
		return err
	}
	r = storage.NormalizeRecord(r)
	if len(r.Recovery) != 3 {
		return errors.New("finish authenticator recovery setup before changing security settings")
	}
	r.ConsoleEnabled = consoleEnabled
	r.OTPAttemptLimit = otpLimit
	r.RecoveryAttemptLimit = recoveryLimit
	r.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return w.store.Save(r)
}

// SetRDPAttemptLimits updates only the per-account RDP failure limits. Console
// protection is left unchanged so the two management sections remain independent.
func (w *Workflow) SetRDPAttemptLimits(otpLimit, recoveryLimit int) error {
	if otpLimit < storage.MinRDPAttemptLimit || otpLimit > storage.MaxRDPAttemptLimit || recoveryLimit < storage.MinRDPAttemptLimit || recoveryLimit > storage.MaxRDPAttemptLimit {
		return errors.New("RDP attempt limits must be between 3 and 10")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if err != nil {
		return err
	}
	r = storage.NormalizeRecord(r)
	if len(r.Recovery) != 3 {
		return errors.New("finish authenticator recovery setup before changing security settings")
	}
	r.OTPAttemptLimit = otpLimit
	r.RecoveryAttemptLimit = recoveryLimit
	r.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return w.store.Save(r)
}

func (w *Workflow) SetConsoleEnabled(enabled bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if err != nil {
		return err
	}
	if len(r.Recovery) != 3 {
		return errors.New("finish authenticator recovery setup before changing console protection")
	}
	r = storage.NormalizeRecord(r)
	r.ConsoleEnabled = enabled
	return w.store.Save(r)
}

// UpdateRecovery changes only salted answer hashes. The caller is authorized
// by the enrollment service using the Windows SID of the signed-in account.
func (w *Workflow) UpdateRecovery(questionIDs, answers []string, now time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if err != nil {
		return err
	}
	r = storage.NormalizeRecord(r)
	if len(r.Recovery) != 3 || r.Secret == "" {
		return errors.New("this account does not have a complete 2FA enrollment")
	}
	recovery, err := enrollment.HashRecovery(questionIDs, answers)
	if err != nil {
		return err
	}
	r.Recovery = recovery
	r.UpdatedAt = now.UTC().Format(time.RFC3339)
	return w.store.Save(r)
}

// Begin returns a provisioning URI for new setup. A legacy record with a TOTP
// secret but no recovery answers enters migration mode and returns an empty URI.
func (w *Workflow) Begin() (uri string, migration bool, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if r, loadErr := w.store.Load(w.sid); loadErr == nil {
		if r.Secret != "" && len(r.Recovery) == 3 {
			return "", false, ErrAlreadyEnrolled
		}
		if r.Secret != "" {
			w.pending, w.migrating = r.Secret, true
			return "", true, nil
		}
		secret, err := totp.NewSecret()
		if err != nil {
			return "", false, err
		}
		uri, err = totp.ProvisioningURI(secret, Issuer, w.account)
		if err != nil {
			return "", false, err
		}
		w.pending, w.migrating = secret, false
		return uri, false, nil
	} else if !errors.Is(loadErr, os.ErrNotExist) {
		return "", false, loadErr
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return "", false, err
	}
	uri, err = totp.ProvisioningURI(secret, Issuer, w.account)
	if err != nil {
		return "", false, err
	}
	w.pending, w.migrating = secret, false
	w.failures = 0
	w.lockedUntil = time.Time{}
	return uri, false, nil
}

// BeginReplacement verifies the current authenticator before creating a new
// pending secret. The new secret is not saved until the user verifies it and
// configures fresh recovery answers.
func (w *Workflow) BeginReplacement(code string, now time.Time) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, err := w.store.Load(w.sid)
	if err != nil {
		return "", err
	}
	step, err := totp.Verify(r.Secret, code, now, enrollmentWindow)
	if err != nil || step <= r.LastAcceptedStep {
		return "", totp.ErrInvalidCode
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return "", err
	}
	uri, err := totp.ProvisioningURI(secret, Issuer, w.account)
	if err != nil {
		return "", err
	}
	w.pending, w.migrating = secret, false
	w.failures = 0
	w.lockedUntil = time.Time{}
	return uri, nil
}

func (w *Workflow) Verify(code string, questionIDs, answers []string, now time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pending == "" {
		return ErrNoEnrollment
	}
	if now.Before(w.lockedUntil) {
		return ErrRateLimited
	}
	step, err := totp.Verify(w.pending, code, now, enrollmentWindow)
	if err != nil {
		w.failures++
		if w.failures >= FailureLimit {
			w.lockedUntil = now.Add(FailureLockout)
			w.failures = 0
		}
		return totp.ErrInvalidCode
	}
	recovery, err := enrollment.HashRecovery(questionIDs, answers)
	if err != nil {
		return err
	}
	record := storage.NormalizeRecord(storage.Record{SID: w.sid, Secret: w.pending, LastAcceptedStep: step, Recovery: recovery, UpdatedAt: now.UTC().Format(time.RFC3339)})
	if previous, loadErr := w.store.Load(w.sid); loadErr == nil {
		previous = storage.NormalizeRecord(previous)
		record.ConsoleEnabled = previous.ConsoleEnabled
		record.OTPAttemptLimit = previous.OTPAttemptLimit
		record.RecoveryAttemptLimit = previous.RecoveryAttemptLimit
		record.RequireEnrollment = false
	}
	if w.migrating {
		old, loadErr := w.store.Load(w.sid)
		if loadErr != nil || old.Secret != w.pending {
			return errors.New("legacy enrollment changed; restart recovery setup")
		}
		old = storage.NormalizeRecord(old)
		record.LastAcceptedStep = max(old.LastAcceptedStep, step)
		record.ConsoleEnabled = old.ConsoleEnabled
		record.OTPAttemptLimit = old.OTPAttemptLimit
		record.RecoveryAttemptLimit = old.RecoveryAttemptLimit
		record.RequireEnrollment = false
	}
	if err := w.store.Save(record); err != nil {
		return fmt.Errorf("save enrollment: %w", err)
	}
	w.pending, w.migrating = "", false
	w.failures = 0
	return nil
}

func (w *Workflow) Cancel() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pending, w.migrating = "", false
	w.failures = 0
	w.lockedUntil = time.Time{}
}

// Remove disables this account's optional second factor. The caller is already
// authenticated as the account through the enrollment service.
func (w *Workflow) Remove() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.store.Delete(w.sid)
}

// CompleteRecovery verifies all three stored answers and deletes enrollment.
// The login credential provider verifies recovery before submitting the
// already-provided Windows password to the normal authentication package.
func CompleteRecovery(store storage.Store, sid string, answers []string) error {
	record, err := store.Load(sid)
	if err != nil {
		return err
	}
	if err := enrollment.VerifyStoredRecovery(record, answers); err != nil {
		return err
	}
	return store.Delete(sid)
}
