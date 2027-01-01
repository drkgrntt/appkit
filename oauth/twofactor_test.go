package oauth_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/oauth"
	"github.com/drkgrntt/appkit/twofactor"
)

// fakeFactor is on for some users, and takes the code "good" once each.
type fakeFactor struct {
	on      []uuid.UUID
	err     error // what every Check answers, if set
	checked []string
}

func (f *fakeFactor) Enabled(_ context.Context, user uuid.UUID) (bool, error) {
	return slices.Contains(f.on, user), nil
}

func (f *fakeFactor) Check(_ context.Context, _ uuid.UUID, code string) error {
	f.checked = append(f.checked, code)
	if f.err != nil {
		return f.err
	}
	if code != "good" {
		return twofactor.ErrWrongCode
	}
	return nil
}

var _ oauth.SecondFactor = (*twofactor.Store)(nil)

func TestAllowNeedsACodeWhenTheUserHasASecondFactor(t *testing.T) {
	f := &fakeFactor{}
	w := newWorld(t, true, f)
	f.on = []uuid.UUID{w.owner}
	client := w.register("Claude", claude)
	_, challenge := pkce()
	v := authValues(client, claude, challenge)

	res, body := w.authorize(w.owner, v)
	if res.StatusCode != 200 || !strings.Contains(body, `name="two_factor_code"`) {
		t.Fatalf("no code field: %d %s", res.StatusCode, body)
	}
	v.Set("decision", "allow")
	v.Set("org_id", w.org.String())
	refuse := func(what, code string, status int) {
		t.Helper()
		sent := clone(v)
		if code != "" {
			sent.Set("two_factor_code", code)
		}
		res, body := w.consent(w.owner, sent)
		if res.StatusCode != status || res.Header.Get("Location") != "" {
			t.Errorf("%s: %d to %q", what, res.StatusCode, res.Header.Get("Location"))
		}
		// The page comes back whole, to try again.
		if !strings.Contains(body, `role="alert"`) || !strings.Contains(body, `name="code_challenge"`) ||
			!strings.Contains(res.Header.Get("Content-Security-Policy"), "form-action 'self' https://claude.ai") {
			t.Errorf("%s: %s", what, body)
		}
		if n := w.count(`SELECT count(*) FROM oauth_grants`); n != 0 {
			t.Fatalf("%s: %d grants", what, n)
		}
	}
	refuse("no code", "", 422)
	refuse("a wrong code", "bad", 422)
	// In the address instead of the form, it does not count.
	res, _ = w.do(req{method: "POST", path: oauth.AuthorizePath + "?two_factor_code=good", body: v.Encode(), contentType: formType, user: w.owner})
	if res.StatusCode != 422 {
		t.Errorf("a code in the address: %d", res.StatusCode)
	}
	f.err = twofactor.ErrTooManyTries
	refuse("too many tries", "good", 429)
	f.err = errors.New("database is gone")
	sent := clone(v)
	sent.Set("two_factor_code", "good")
	if res, _ := w.consent(w.owner, sent); res.StatusCode != 500 || w.count(`SELECT count(*) FROM oauth_grants`) != 0 {
		t.Errorf("a failing check: %d", res.StatusCode)
	}
	f.err = nil

	sent.Set("two_factor_code", "good")
	res, body = w.consent(w.owner, sent)
	if _, q := location(t, res); res.StatusCode != 303 || q.Get("code") == "" {
		t.Fatalf("with the code: %d %s", res.StatusCode, body)
	}
}

func TestCancelAndOtherUsersNeedNoCode(t *testing.T) {
	f := &fakeFactor{}
	w := newWorld(t, true, f)
	f.on = []uuid.UUID{w.owner}
	client := w.register("Claude", claude)
	_, challenge := pkce()
	v := authValues(client, claude, challenge)

	v.Set("decision", "cancel")
	res, _ := w.consent(w.owner, v)
	if _, q := location(t, res); q.Get("error") != "access_denied" {
		t.Errorf("cancel: %d %v", res.StatusCode, q)
	}
	if _, body := w.authorize(w.owner, v); !strings.Contains(body, "formnovalidate") {
		t.Error("the empty code field would block Cancel")
	}
	if _, body := w.authorize(w.other, v); strings.Contains(body, "two_factor_code") {
		t.Error("asked a user without it for a code")
	}
	w.allow(w.other, w.org2, claude, false)
	// Someone who may not connect is refused before their code is looked at.
	f.on = []uuid.UUID{w.member}
	v.Set("decision", "allow")
	v.Set("org_id", w.org.String())
	v.Set("two_factor_code", "good")
	if res, _ := w.consent(w.member, v); res.StatusCode != 403 || len(f.checked) != 0 {
		t.Errorf("a member: %d, checked %v", res.StatusCode, f.checked)
	}
}
