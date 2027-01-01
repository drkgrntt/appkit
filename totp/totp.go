// Package totp is the time-based one-time codes of an authenticator app
// (RFC 6238): SHA-1, 6 digits, a new code every 30 seconds.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// Period is how long one code is current.
	Period = 30 * time.Second
	// Skew is how many steps before and after now are also accepted, for a
	// phone whose clock is off or a code typed as it changes.
	Skew   = 1
	digits = 6
	// secretSize is the size of the HMAC-SHA-1 output, as RFC 4226 advises.
	secretSize = 20
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret makes a random secret.
func NewSecret() ([]byte, error) {
	b := make([]byte, secretSize)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// Encode is a secret as it is typed into an authenticator app.
func Encode(secret []byte) string { return encoding.EncodeToString(secret) }

// Step is the number of the period t falls in.
func Step(t time.Time) int64 { return t.Unix() / int64(Period/time.Second) }

// Code is the code for one step.
func Code(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", digits, n%1_000_000)
}

// Match returns the step code belongs to, among those accepted at t. Only steps
// after the given one count: store the step returned and pass it next time, so
// that a code works once.
func Match(secret []byte, code string, t time.Time, after int64) (int64, bool) {
	now := Step(t)
	var found int64
	ok := false
	// Every step is compared, so the time taken doesn't tell which one matched.
	for step := now - Skew; step <= now+Skew; step++ {
		if subtle.ConstantTimeCompare([]byte(Code(secret, step)), []byte(code)) == 1 && step > after && !ok {
			found, ok = step, true
		}
	}
	return found, ok
}

// URI is the otpauth address an authenticator app reads from a QR code. It
// holds the secret, so it must never be logged or put in a link.
func URI(secret []byte, issuer, account string) string {
	q := url.Values{
		"secret": {Encode(secret)}, "issuer": {issuer}, "algorithm": {"SHA1"},
		"digits": {strconv.Itoa(digits)}, "period": {strconv.Itoa(int(Period / time.Second))},
	}
	// Apps read %20 and not +, which url.Values writes for a space.
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + account}
	return u.String() + "?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}
