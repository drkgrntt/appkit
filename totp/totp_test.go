package totp_test

import (
	"net/url"
	"testing"
	"time"

	"github.com/drkgrntt/appkit/totp"
)

// RFC 6238 appendix B, SHA-1, cut to 6 digits.
var secret = []byte("12345678901234567890")

func TestRFCVectors(t *testing.T) {
	for at, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		if got := totp.Code(secret, totp.Step(time.Unix(at, 0))); got != want {
			t.Errorf("at %d: %s, want %s", at, got, want)
		}
	}
}

func TestMatchRefuses(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	step := totp.Step(now)
	for name, code := range map[string]string{
		"empty": "", "short": "12345", "two steps old": totp.Code(secret, step-2), "two steps ahead": totp.Code(secret, step+2),
		"with a space": totp.Code(secret, step) + " ",
	} {
		if _, ok := totp.Match(secret, code, now, 0); ok {
			t.Errorf("%s was accepted", name)
		}
	}
	// A code works once, and nothing older than one already used works.
	for _, s := range []int64{step, step - 1} {
		if _, ok := totp.Match(secret, totp.Code(secret, s), now, step); ok {
			t.Errorf("step %d was accepted after step %d", s, step)
		}
	}
}

func TestMatchAcceptsOneStepEitherWay(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for d := int64(-1); d <= 1; d++ {
		got, ok := totp.Match(secret, totp.Code(secret, totp.Step(now)+d), now, 0)
		if !ok || got != totp.Step(now)+d {
			t.Errorf("offset %d: %d %v", d, got, ok)
		}
	}
}

func TestURI(t *testing.T) {
	u, err := url.Parse(totp.URI(secret, "My App", "a+b@example.test"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/My App:a+b@example.test" ||
		u.Query().Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || u.Query().Get("issuer") != "My App" {
		t.Errorf("%s", u)
	}
}
