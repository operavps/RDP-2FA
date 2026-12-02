// Package enrollment contains account-bound enrollment and recovery primitives.
package enrollment

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"unicode"

	"golang.org/x/crypto/argon2"
)

const (
	answerSaltBytes = 16
	answerHashBytes = 32
	argonTime       = 3
	argonMemory     = 64 * 1024
	argonThreads    = 2
)

var ErrRecoveryFailed = errors.New("recovery verification failed")

type AnswerHash struct {
	Salt string `json:"salt"`
	Hash string `json:"hash"`
}

// HashAnswer uses a per-answer random salt and Argon2id. Normalization trims,
// folds case, and collapses whitespace; punctuation is retained.
func HashAnswer(answer string) (AnswerHash, error) {
	normalized := normalize(answer)
	if len([]rune(normalized)) < 3 {
		return AnswerHash{}, errors.New("answer must contain at least three characters")
	}
	salt := make([]byte, answerSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return AnswerHash{}, err
	}
	h := argon2.IDKey([]byte(normalized), salt, argonTime, argonMemory, argonThreads, answerHashBytes)
	return AnswerHash{Salt: base64.RawStdEncoding.EncodeToString(salt), Hash: base64.RawStdEncoding.EncodeToString(h)}, nil
}

func VerifyAnswers(expected []AnswerHash, supplied []string) error {
	if len(expected) != 3 || len(supplied) != 3 {
		return ErrRecoveryFailed
	}
	valid := 1
	for i := range expected {
		salt, e1 := base64.RawStdEncoding.DecodeString(expected[i].Salt)
		want, e2 := base64.RawStdEncoding.DecodeString(expected[i].Hash)
		if e1 != nil || e2 != nil || len(salt) != answerSaltBytes || len(want) != answerHashBytes {
			valid = 0
			continue
		}
		got := argon2.IDKey([]byte(normalize(supplied[i])), salt, argonTime, argonMemory, argonThreads, answerHashBytes)
		valid &= subtle.ConstantTimeCompare(got, want)
	}
	if valid != 1 {
		return ErrRecoveryFailed
	}
	return nil
}

func normalize(s string) string {
	var b strings.Builder
	space := true
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if unicode.IsSpace(r) {
			if !space {
				b.WriteByte(' ')
				space = true
			}
			continue
		}
		b.WriteRune(r)
		space = false
	}
	return strings.TrimSpace(b.String())
}
