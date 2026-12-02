package enrollment

import (
	"testing"
	"time"

	"rdp-2fa/internal/totp"
)

func TestEnrollmentRequiresCodeBeforeCommit(t *testing.T) {
	p, err := Begin("S-1-5-21-1", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Commit([]string{"q1", "q2", "q3"}, []AnswerHash{{}, {}, {}}, time.Now()); err != ErrNotVerified {
		t.Fatalf("unverified commit = %v", err)
	}
	now := time.Unix(1_700_000_010, 0)
	code, err := totp.Code(p.Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Verify(code, now, 0); err != nil {
		t.Fatal(err)
	}
	if err = p.Verify(code, now, 0); err == nil {
		t.Fatal("accepted enrollment code twice")
	}
	hashes := []AnswerHash{{Salt: "salt1", Hash: "hash1"}, {Salt: "salt2", Hash: "hash2"}, {Salt: "salt3", Hash: "hash3"}}
	record, err := p.Commit([]string{"q1", "q2", "q3"}, hashes, now)
	if err != nil {
		t.Fatal(err)
	}
	if record.Secret == "" || record.SID != "S-1-5-21-1" || p.Secret != "" {
		t.Fatal("commit did not produce SID-bound record and clear pending secret")
	}
}
