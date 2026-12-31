package sqllint_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/drkgrntt/appkit/sqllint"
)

var rules = sqllint.Rules{
	Tables:         []string{"widgets", "parts", "sessions"},
	DynamicAllowed: []string{"internal/shared/"},
	Exempt:         []string{`SELECT org_id FROM widgets WHERE id = $1`},
}

// The lint must be able to fail, or it protects nothing.
func TestProblem(t *testing.T) {
	for name, q := range map[string]string{
		"unfiltered read":      `SELECT id FROM widgets WHERE id = $1`,
		"unfiltered update":    `UPDATE parts SET size = $2 WHERE id = $1`,
		"unfiltered delete":    `DELETE FROM parts WHERE id = $1`,
		"insert without org":   `INSERT INTO widgets (name) VALUES ($1)`,
		"join missing a side":  `SELECT p.id FROM parts p JOIN widgets w ON w.id = p.widget_id WHERE p.org_id = $1`,
		"one of two subsels":   `t.a IN (SELECT id FROM parts WHERE org_id = $2) OR t.b IN (SELECT id FROM widgets WHERE id = $1)`,
		"org only selected":    `SELECT org_id, id FROM widgets WHERE id = $1`,
		"near an exempt query": `SELECT org_id FROM widgets WHERE id = $2`,
	} {
		if rules.Problem(q) == "" {
			t.Errorf("%s was not flagged: %s", name, q)
		}
	}
	for name, q := range map[string]string{
		"filtered read":   `SELECT id FROM widgets WHERE id = $1 AND org_id = $2`,
		"insert with org": `INSERT INTO widgets (org_id, name) VALUES ($1, $2)`,
		"join both sides": `SELECT p.id FROM parts p JOIN widgets w ON w.id = p.widget_id AND w.org_id = p.org_id WHERE p.org_id = $1`,
		"by secret":       `SELECT user_id FROM sessions WHERE token_hash = $1`,
		"exempt":          `SELECT org_id FROM widgets WHERE id = $1`,
		"other table":     `SELECT id FROM users WHERE email = $1`,
	} {
		if why := rules.Problem(q); why != "" {
			t.Errorf("%s was flagged: %s (%s)", name, why, q)
		}
	}
}

func TestDynamicProblem(t *testing.T) {
	for _, q := range []string{"DELETE FROM ", "UPDATE ", "SELECT id FROM "} {
		if rules.DynamicProblem("internal/x/x.go", q) == "" {
			t.Errorf("%q was not flagged", q)
		}
		if rules.DynamicProblem("internal/shared/x.go", q) != "" {
			t.Errorf("%q was flagged in an allowed path", q)
		}
	}
	if rules.DynamicProblem("x.go", "FOR UPDATE") != "" || rules.DynamicProblem("x.go", "from") != "" {
		t.Error("ordinary text was flagged")
	}
	quoted := sqllint.Rules{Dynamic: regexp.MustCompile(`(?i)\bFROM\s+"`)}
	if quoted.DynamicProblem("x.go", `SELECT a FROM "`) == "" || quoted.DynamicProblem("x.go", "DELETE FROM ") != "" {
		t.Error("a custom pattern did not replace the default")
	}
}

type recorder struct {
	testing.TB
	errors []string
}

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}

func TestScan(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"a.go":      "package a\nconst good = `SELECT id FROM widgets WHERE org_id = $1`\nconst bad = `DELETE FROM parts`\nconst dyn = `DELETE FROM `\n",
		"a_test.go": "package a\nconst ignored = `DELETE FROM widgets`\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r := &recorder{TB: t}
	rules.Scan(r, 3, dir)
	all := strings.Join(r.errors, "\n")
	for _, want := range []string{"filters org_id", "run time", "only 2 SQL statements"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if len(r.errors) != 3 {
		t.Errorf("%d errors, want 3:\n%s", len(r.errors), all)
	}
}

func TestColumnNamesTheOwner(t *testing.T) {
	r := sqllint.Rules{Tables: []string{"wins"}, Column: "user_id"}
	for _, bad := range []string{
		`SELECT id FROM wins WHERE id = $1`,
		`SELECT id FROM wins WHERE id = $1 AND org_id = $2`,
		`UPDATE wins SET title = $1 WHERE created_by_user_id = $2`,
		`INSERT INTO wins (title) VALUES ($1)`,
	} {
		if r.Problem(bad) == "" {
			t.Errorf("not flagged: %s", bad)
		}
	}
	for _, good := range []string{
		`SELECT id FROM wins WHERE id = $1 AND user_id = $2`,
		`INSERT INTO wins (user_id, title) VALUES ($1, $2)`,
	} {
		if why := r.Problem(good); why != "" {
			t.Errorf("flagged: %s (%s)", good, why)
		}
	}
}
