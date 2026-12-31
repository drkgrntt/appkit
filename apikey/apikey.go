// Package apikey holds what every API token has in common: how one is made,
// hashed and named. Only a SHA-256 of a token is ever stored; tokens are
// random, so no salt is needed.
//
// The records live in an api_tokens table. Use orgkeys when a token belongs to
// an org, or userkeys when it belongs to one user.
package apikey

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/drkgrntt/appkit/apperr"
)

const (
	// MaxName is the longest token name, in characters.
	MaxName = 100
	// MaxList is the most tokens one list returns.
	MaxList = 200
	// TouchEvery keeps a busy client from writing last_used_at on every call.
	TouchEvery = 5 * time.Minute
)

// ErrNoToken means the token is unknown, revoked or expired.
var ErrNoToken = errors.New("no such API token")

// Generate makes a new token: prefix, then 32 random bytes.
func Generate(prefix string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random token: %w", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// Hash is what is stored for a token.
func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// CheckName returns the name to store, or an apperr.Invalid saying what is
// wrong with it.
func CheckName(name string) (string, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return "", apperr.Invalid("Enter a name.")
	case !utf8.ValidString(name) || strings.ContainsRune(name, 0):
		return "", apperr.Invalid("Name has characters that can't be saved.")
	case utf8.RuneCountInString(name) > MaxName:
		return "", apperr.Invalid("Name is limited to 100 characters.")
	}
	return name, nil
}
