package enrollment

import (
	"encoding/json"
	"errors"
	"time"

	"rdp-2fa/internal/storage"
	"rdp-2fa/internal/totp"
)

var ErrNotVerified = errors.New("authenticator enrollment has not been verified")

// Pending keeps a new secret in the enrollment workflow only. Applications
// must discard it when the wizard closes and must not log Secret or URI values.
type Pending struct {
	SID          string
	Account      string
	Secret       string
	verified     bool
	acceptedStep int64
}

func Begin(sid, account string) (*Pending, error) {
	if sid == "" || account == "" {
		return nil, errors.New("SID and account are required")
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return nil, err
	}
	return &Pending{SID: sid, Account: account, Secret: secret, acceptedStep: -1}, nil
}

func (p *Pending) ProvisioningURI(issuer string) (string, error) {
	if p == nil || p.Secret == "" || p.verified {
		return "", errors.New("enrollment is not pending")
	}
	return totp.ProvisioningURI(p.Secret, issuer, p.Account)
}

func (p *Pending) Verify(code string, now time.Time, window uint) error {
	if p == nil || p.Secret == "" || p.verified {
		return errors.New("enrollment is not pending")
	}
	step, err := totp.Verify(p.Secret, code, now, window)
	if err != nil {
		return err
	}
	if step <= p.acceptedStep {
		return totp.ErrInvalidCode
	}
	p.acceptedStep, p.verified = step, true
	return nil
}

// Commit refuses to persist an unverified secret. Recovery question labels and
// serialized Argon2id hashes are retained; answer text is never included.
func (p *Pending) Commit(questions []string, hashes []AnswerHash, now time.Time) (storage.Record, error) {
	if p == nil || !p.verified || p.Secret == "" {
		return storage.Record{}, ErrNotVerified
	}
	if len(questions) != 3 || len(hashes) != 3 {
		return storage.Record{}, errors.New("exactly three recovery questions are required")
	}
	recovery := make([]storage.Recovery, 3)
	for i := range recovery {
		encoded, err := json.Marshal(hashes[i])
		if err != nil {
			return storage.Record{}, err
		}
		recovery[i] = storage.Recovery{Question: questions[i], AnswerHash: string(encoded)}
	}
	r := storage.Record{SID: p.SID, Secret: p.Secret, LastAcceptedStep: p.acceptedStep, Recovery: recovery, UpdatedAt: now.UTC().Format(time.RFC3339)}
	p.Secret = "" // drop the pending reference after creating the record for secure storage.
	return r, nil
}

func (p *Pending) Cancel() {
	if p != nil {
		p.Secret = ""
		p.verified = false
	}
}
