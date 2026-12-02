package storage

import (
	"errors"
	"os"
)

var ErrUnsupported = errors.New("protected storage is supported only on Windows")

// Record is bound to a stable Windows SID, never a display name alone.
type Record struct {
	SID                    string `json:"sid"`
	Secret                 string `json:"secret"`
	RequireEnrollment      bool   `json:"require_enrollment,omitempty"`
	ConsoleEnabled         bool   `json:"console_enabled,omitempty"`
	LastAcceptedStep       int64  `json:"last_accepted_step"`
	OTPAttemptLimit        int    `json:"rdp_otp_attempt_limit,omitempty"`
	OTPFailedAttempts      int    `json:"rdp_otp_failed_attempts,omitempty"`
	OTPLockedUntil         string `json:"rdp_otp_locked_until,omitempty"`
	OTPBlocked             bool   `json:"rdp_otp_blocked,omitempty"`
	RecoveryAttemptLimit   int    `json:"rdp_recovery_attempt_limit,omitempty"`
	RecoveryFailedAttempts int    `json:"rdp_recovery_failed_attempts,omitempty"`
	RecoveryLockedUntil    string `json:"rdp_recovery_locked_until,omitempty"`
	RecoveryBlocked        bool   `json:"rdp_recovery_blocked,omitempty"`
	// Legacy shared RDP failure state is read only for record migration.
	FailedAttempts int        `json:"failed_attempts,omitempty"`
	LockedUntil    string     `json:"locked_until,omitempty"`
	Recovery       []Recovery `json:"recovery,omitempty"`
	UpdatedAt      string     `json:"updated_at"`
}

const (
	DefaultRDPAttemptLimit = 5
	MinRDPAttemptLimit     = 3
	MaxRDPAttemptLimit     = 10
)

// NormalizeRecord fills defaults and migrates the former shared RDP lockout
// state into independent OTP and recovery lockouts. The legacy fields are
// cleared so future saves use only the current schema.
func NormalizeRecord(r Record) Record {
	if r.OTPAttemptLimit == 0 && r.RecoveryAttemptLimit == 0 {
		r.OTPFailedAttempts = r.FailedAttempts
		r.RecoveryFailedAttempts = r.FailedAttempts
		r.OTPLockedUntil = r.LockedUntil
		r.RecoveryLockedUntil = r.LockedUntil
	}
	if r.OTPAttemptLimit == 0 {
		r.OTPAttemptLimit = DefaultRDPAttemptLimit
	}
	if r.RecoveryAttemptLimit == 0 {
		r.RecoveryAttemptLimit = DefaultRDPAttemptLimit
	}
	r.FailedAttempts = 0
	r.LockedUntil = ""
	return r
}

type Recovery struct {
	Question   string `json:"question"`
	AnswerHash string `json:"answer_hash"`
}

// Store implementations must enforce restrictive ACLs and authenticate callers.
type Store interface {
	Load(sid string) (Record, error)
	Save(Record) error
	Delete(sid string) error
}

// MigrateRecords copies records from a previous protected store, leaving the
// source intact until an installer or administrator explicitly removes it.
func MigrateRecords(source, destination Store, sids []string) error {
	for _, sid := range sids {
		if _, err := destination.Load(sid); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		record, err := source.Load(sid)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		if err := destination.Save(record); err != nil {
			return err
		}
	}
	return nil
}
