package orgctx_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/orgctx"
)

func TestAMissingUser(t *testing.T) {
	for name, ctx := range map[string]context.Context{
		"empty":    context.Background(),
		"nil user": orgctx.WithUser(context.Background(), uuid.Nil),
		"org only": orgctx.With(context.Background(), uuid.New()),
	} {
		if user, err := orgctx.UserFrom(ctx); !errors.Is(err, orgctx.ErrNoUser) || user != uuid.Nil {
			t.Errorf("%s: got %v, %v", name, user, err)
		}
		if orgctx.User(ctx).Valid {
			t.Errorf("%s: User is valid", name)
		}
	}
	want := uuid.New()
	ctx := orgctx.WithUser(context.Background(), want)
	if got, err := orgctx.UserFrom(ctx); err != nil || got != want {
		t.Errorf("UserFrom: got %v, %v", got, err)
	}
	if got := orgctx.User(ctx); !got.Valid || got.UUID != want {
		t.Errorf("User: got %v", got)
	}
}

func TestIsOwnerFollowsTheCurrentChoice(t *testing.T) {
	for name, c := range map[string]struct {
		choices []orgctx.Choice
		owner   bool
	}{
		"none":            {nil, false},
		"current owner":   {[]orgctx.Choice{{Role: "member"}, {Role: "owner", Current: true}}, true},
		"owner elsewhere": {[]orgctx.Choice{{Role: "owner"}, {Role: "member", Current: true}}, false},
	} {
		ctx := orgctx.WithChoices(context.Background(), c.choices)
		if got := orgctx.IsOwner(ctx); got != c.owner {
			t.Errorf("%s: IsOwner = %v", name, got)
		}
		if got := len(orgctx.Choices(ctx)); got != len(c.choices) {
			t.Errorf("%s: %d choices", name, got)
		}
	}
}
