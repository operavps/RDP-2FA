// Package rdpauth verifies the server-side second factor for an RDP logon.
package rdpauth

import (
	"errors"
	"os"
	"time"

	"rdp-2fa/internal/enrollment"
	"rdp-2fa/internal/storage"
	"rdp-2fa/internal/totp"
)

const (
	FailureLimit = 5
)

var (
	ErrNotEnrolled       = errors.New("account is not enrolled")
	ErrEnrollmentPending = errors.New("recovery setup is incomplete")
	ErrRateLimited       = errors.New("too many attempts; this RDP authentication method is blocked until 2FA is reset from console management")
)

// Verify checks one submitted OTP and persists replay protection and a
// per-account failure lockout. An unenrolled account returns enrolled=false
// so the caller can preserve the configured opt-in policy.
func Verify(store storage.Store, sid, code string, now time.Time) (enrolled bool, err error) {
	return VerifyForConsole(store, sid, code, now, false)
}

// RequiresOTP reports the sign-in policy without changing counters, replay
// state, timestamps, or any other enrollment data. Verification remains the
// authoritative enforcement step when credentials are submitted.
func RequiresOTP(store storage.Store, sid string, console bool) (bool, error) {
	record, err := store.Load(sid)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if record.SID != sid {
		return true, errors.New("stored enrollment is invalid")
	}
	if record.Secret == "" {
		if record.RequireEnrollment {
			return false, nil
		}
		return true, errors.New("stored enrollment is invalid")
	}
	record = storage.NormalizeRecord(record)
	if console && !record.ConsoleEnabled {
		return false, nil
	}
	return true, nil
}

// AttemptsRemaining reports the RDP challenge attempts remaining without
// changing the stored counters. A blocked challenge reports zero.
func AttemptsRemaining(store storage.Store, sid string, recovery bool) (int, error) {
	record, err := store.Load(sid)
	if err != nil {
		return 0, err
	}
	if record.SID != sid || record.Secret == "" {
		return 0, errors.New("stored enrollment is invalid")
	}
	record = storage.NormalizeRecord(record)
	limit, failed, blocked := record.OTPAttemptLimit, record.OTPFailedAttempts, record.OTPBlocked
	if recovery {
		limit, failed, blocked = record.RecoveryAttemptLimit, record.RecoveryFailedAttempts, record.RecoveryBlocked
	}
	if blocked || limit <= 0 || failed >= limit {
		return 0, nil
	}
	return limit - failed, nil
}

// VerifyForConsole applies OTP to RDP logons unconditionally for enrolled
// accounts, and to local console logons only when that account opted in.
func VerifyForConsole(store storage.Store, sid, code string, now time.Time, console bool) (enrolled bool, err error) {
	record, err := store.Load(sid)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if record.SID != sid {
		return true, errors.New("stored enrollment is invalid")
	}
	if record.Secret == "" {
		if record.RequireEnrollment {
			return false, nil
		}
		return true, errors.New("stored enrollment is invalid")
	}
	record = storage.NormalizeRecord(record)
	if console && !record.ConsoleEnabled {
		return false, nil
	}
	if len(record.Recovery) != 3 {
		return true, ErrEnrollmentPending
	}
	if console {
		step, verifyErr := totp.Verify(record.Secret, code, now, 1)
		if verifyErr == nil && step <= record.LastAcceptedStep {
			verifyErr = totp.ErrInvalidCode
		}
		if verifyErr != nil {
			return true, totp.ErrInvalidCode
		}
		record.LastAcceptedStep = step
		record.UpdatedAt = now.UTC().Format(time.RFC3339)
		if err := store.Save(record); err != nil {
			return true, err
		}
		return true, nil
	}
	if record.OTPBlocked {
		return true, ErrRateLimited
	}
	if record.OTPLockedUntil != "" {
		until, parseErr := time.Parse(time.RFC3339, record.OTPLockedUntil)
		if parseErr == nil && now.Before(until) {
			return true, ErrRateLimited
		}
		record.OTPLockedUntil = ""
		record.OTPFailedAttempts = 0
	}
	step, verifyErr := totp.Verify(record.Secret, code, now, 1)
	if verifyErr == nil && step <= record.LastAcceptedStep {
		verifyErr = totp.ErrInvalidCode
	}
	if verifyErr != nil {
		record.OTPFailedAttempts++
		if record.OTPFailedAttempts >= record.OTPAttemptLimit {
			record.OTPFailedAttempts = 0
			record.OTPBlocked = true
		}
		if saveErr := store.Save(record); saveErr != nil {
			return true, saveErr
		}
		if record.OTPBlocked || record.OTPLockedUntil != "" {
			return true, ErrRateLimited
		}
		return true, totp.ErrInvalidCode
	}
	record.LastAcceptedStep = step
	record.OTPFailedAttempts = 0
	record.OTPLockedUntil = ""
	record.UpdatedAt = now.UTC().Format(time.RFC3339)
	if err := store.Save(record); err != nil {
		return true, err
	}
	return true, nil
}

func RecoveryQuestions(store storage.Store, sid string) ([]enrollment.RecoveryQuestion, error) {
	record, err := store.Load(sid)
	if err != nil {
		return nil, err
	}
	return enrollment.RecoveryQuestionsFor(record)
}

func Recover(store storage.Store, sid string, answers []string, now time.Time) error {
	record, err := store.Load(sid)
	if err != nil {
		return err
	}
	record = storage.NormalizeRecord(record)
	if record.RecoveryBlocked {
		return ErrRateLimited
	}
	if record.RecoveryLockedUntil != "" {
		until, parseErr := time.Parse(time.RFC3339, record.RecoveryLockedUntil)
		if parseErr == nil && now.Before(until) {
			return ErrRateLimited
		}
		record.RecoveryLockedUntil = ""
		record.RecoveryFailedAttempts = 0
	}
	if err := enrollment.VerifyStoredRecovery(record, answers); err != nil {
		record.RecoveryFailedAttempts++
		if record.RecoveryFailedAttempts >= record.RecoveryAttemptLimit {
			record.RecoveryFailedAttempts = 0
			record.RecoveryBlocked = true
		}
		if saveErr := store.Save(record); saveErr != nil {
			return saveErr
		}
		if record.RecoveryBlocked || record.RecoveryLockedUntil != "" {
			return ErrRateLimited
		}
		return err
	}
	return store.Delete(sid)
}
