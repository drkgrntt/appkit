package apikey_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/drkgrntt/appkit/apikey"
	"github.com/drkgrntt/appkit/apperr"
)

// Token and hash pairs made by each app's own code before it moved here. Stored
// hashes like these must keep matching.
func TestHashMatchesTheOldCode(t *testing.T) {
	for secret, hash := range map[string]string{
		"pipeline_zzhXM3GPzmqrc8Wvd3EezRRcoXAjQm6LkzREm_ZIm98": "9319c71370d9c039f82b27232179e0c421f2c58dba2ce8e2023b8c7dcd00a4dd",
		"desk_9bmF0fHz4Rm74cVYFtwYUuJS48697TBEjjt7xlbpRBc":     "bbbbea1a8c60ed56d2d25ff2341ae079198af92809a4f093cbff96d2f65fbcca",
		"ledger_bqOnJSUlOmQCW4tJJr_TT2LVwZwsLDWCqckqowH6oLw":   "cdcd0d542332d52756f131ae6225430ba00edaf5879a39178242f4284d685024",
		"jobs_6r2WGL8d4tQ8Ibx9aP6SLHFJ8Em34yAr1hJM-TJiCus":     "2beedf21a470d8c48ce3d38c556905358a3564feb5eb80c7beb8ef1eaa3c999a",
	} {
		if got := apikey.Hash(secret); got != hash {
			t.Errorf("Hash(%s) = %s, want %s", secret, got, hash)
		}
	}
}

func TestGenerate(t *testing.T) {
	a, err := apikey.Generate("x_")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := apikey.Generate("x_")
	if a == b {
		t.Error("two tokens are the same")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(a, "x_"))
	if !strings.HasPrefix(a, "x_") || err != nil || len(raw) != 32 {
		t.Errorf("token %q is not the prefix plus 32 bytes", a)
	}
}

func TestCheckName(t *testing.T) {
	if got, err := apikey.CheckName("  laptop "); got != "laptop" || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
	if _, err := apikey.CheckName(strings.Repeat("é", apikey.MaxName)); err != nil {
		t.Errorf("a name at the limit: %v", err)
	}
	for name, want := range map[string]string{
		"   ":                    "Enter a name.",
		"a\x00b":                 "Name has characters that can't be saved.",
		"a\xffb":                 "Name has characters that can't be saved.",
		strings.Repeat("a", 101): "Name is limited to 100 characters.",
	} {
		_, err := apikey.CheckName(name)
		if msg, ok := apperr.Message(err); !ok || msg != want {
			t.Errorf("CheckName(%q) = %v, want %q", name, err, want)
		}
	}
}
