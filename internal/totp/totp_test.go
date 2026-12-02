package totp

import (
	"net/url"
	"testing"
	"time"
)

func TestVerifyAndWindow(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // RFC 6238 test secret.
	now := time.Unix(59, 0)
	code, err := Code(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if code != "287082" {
		t.Fatalf("code = %s", code)
	}
	if _, err = Verify(secret, code, now, 0); err != nil {
		t.Fatal(err)
	}
	if _, err = Verify(secret, "000000", now, 0); err == nil {
		t.Fatal("accepted incorrect code")
	}
	if _, err = Verify(secret, code, now.Add(60*time.Second), 0); err == nil {
		t.Fatal("accepted expired code")
	}
}

func TestProvisioningURI(t *testing.T) {
	u, err := ProvisioningURI("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "RDP-2FA", "alice@example.test")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	q := parsed.Query()
	if parsed.Scheme != "otpauth" || parsed.Host != "totp" || q.Get("issuer") != "RDP-2FA" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Fatalf("unexpected URI: %s", u)
	}
}

func TestSecretIsRandomAndValid(t *testing.T) {
	a, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("duplicate secrets")
	}
	if _, err := decodeSecret(a); err != nil {
		t.Fatal(err)
	}
}
