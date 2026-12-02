// Package totp implements the RFC 6238 six-digit SHA-1 profile used by Google
// Authenticator. It deliberately has no network or logging dependencies.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	Digits      = 6
	Period      = 30 * time.Second
	SecretBytes = 20
)

var ErrInvalidCode = errors.New("invalid or expired authenticator code")

func NewSecret() (string, error) {
	b := make([]byte, SecretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate TOTP secret: %w", err)
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

func Code(secret string, t time.Time) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	return codeAt(key, uint64(t.Unix()/int64(Period/time.Second))), nil
}

// Verify accepts a symmetric window around now. window=1 allows the preceding,
// current, and following 30-second steps. The caller must persist accepted step.
func Verify(secret, candidate string, now time.Time, window uint) (int64, error) {
	if len(candidate) != Digits {
		return 0, ErrInvalidCode
	}
	for _, c := range candidate {
		if c < '0' || c > '9' {
			return 0, ErrInvalidCode
		}
	}
	key, err := decodeSecret(secret)
	if err != nil {
		return 0, err
	}
	current := now.Unix() / int64(Period/time.Second)
	matched := int64(-1)
	for offset := -int64(window); offset <= int64(window); offset++ {
		step := current + offset
		if step < 0 {
			continue
		}
		want := codeAt(key, uint64(step))
		if subtle.ConstantTimeCompare([]byte(want), []byte(candidate)) == 1 {
			matched = step
		}
	}
	if matched < 0 {
		return 0, ErrInvalidCode
	}
	return matched, nil
}

func ProvisioningURI(secret, issuer, account string) (string, error) {
	if _, err := decodeSecret(secret); err != nil {
		return "", err
	}
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(account) == "" {
		return "", errors.New("issuer and account are required")
	}
	label := issuer + ":" + account
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + label, RawPath: "/" + url.PathEscape(label)}
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func decodeSecret(secret string) ([]byte, error) {
	secret = strings.ToUpper(strings.TrimSpace(secret))
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(secret, "="))
	if err != nil || len(b) < 16 {
		return nil, errors.New("invalid TOTP secret")
	}
	return b, nil
}

func codeAt(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	h := hmac.New(sha1.New, key)
	_, _ = h.Write(msg[:])
	sum := h.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff) % 1_000_000
	return fmt.Sprintf("%06d", value)
}
