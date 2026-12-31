// Package sqllint is a test check for apps where rows belong to an org (or a
// user): every SQL statement that touches an owned table must filter or insert
// org_id (or the column Rules names). It
// scans the SQL string literals in the Go code. It cannot see SQL built from
// pieces at run time, so a statement assembled that way needs its own
// cross-tenant test.
package sqllint

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Rules says what one app owns and what it is allowed to do.
type Rules struct {
	// Tables are the tables whose rows belong to an org.
	Tables []string
	// Column says whose a row is. Empty means org_id.
	Column string
	// Dynamic matches a literal whose table name is added at run time. Nil
	// means TrailingKeyword.
	Dynamic *regexp.Regexp
	// DynamicAllowed lists slash-separated path fragments where a run-time
	// table name is allowed.
	DynamicAllowed []string
	// Exempt lists whole statements that may skip the org filter.
	Exempt []string
}

// TrailingKeyword matches a literal ending in the keyword a table name follows.
var TrailingKeyword = regexp.MustCompile(`(?is)(^\s*(SELECT|DELETE|INSERT)\b.*\b(FROM|JOIN|INTO)\s*$)|(^\s*UPDATE\s*$)`)

// A row found by its secret hash decides the org, so it cannot be filtered by
// an org it does not know yet.
var bySecret = regexp.MustCompile(`(?is)\bWHERE\b[^;]*\b(previous_)?token_hash\s*=\s*\$`)

func (r Rules) column() string {
	if r.Column == "" {
		return "org_id"
	}
	return r.Column
}

func (r Rules) tables() string { return "(" + strings.Join(r.Tables, "|") + ")" }

func (r Rules) ownedRef() *regexp.Regexp {
	return regexp.MustCompile(`(?is)\b(FROM|JOIN|UPDATE|INTO)\s+` + r.tables() + `\b`)
}

// Problem explains why one statement breaks the org rule, or returns "".
func (r Rules) Problem(sql string) string {
	refs := r.ownedRef().FindAllStringSubmatch(sql, -1)
	if len(refs) == 0 {
		return ""
	}
	var reads int
	for _, ref := range refs {
		if !strings.EqualFold(ref[1], "INTO") {
			reads++
		}
	}
	column := r.column()
	filter := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(column) + `\s*=`)
	named := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(column) + `\b`)
	// The column list of an INSERT, to check the column is in it.
	insertCols := regexp.MustCompile(`(?is)\bINSERT\s+INTO\s+` + r.tables() + `\s*\(([^)]*)\)`)
	for _, m := range insertCols.FindAllStringSubmatch(sql, -1) {
		if !named.MatchString(m[2]) {
			return "INSERT into " + m[1] + " does not set " + column
		}
	}
	if reads == 0 || bySecret.MatchString(sql) || slices.Contains(r.Exempt, sql) {
		return ""
	}
	if got := len(filter.FindAllString(sql, -1)); got < reads {
		return "reads or changes an owned table " + plural(reads) + " but filters " + column + " " + plural(got)
	}
	return ""
}

func plural(n int) string { return strconv.Itoa(n) + " time(s)" }

// DynamicProblem flags a run-time table name in a file that may not have one.
func (r Rules) DynamicProblem(path, sql string) string {
	dynamic := r.Dynamic
	if dynamic == nil {
		dynamic = TrailingKeyword
	}
	if !dynamic.MatchString(sql) {
		return ""
	}
	for _, allowed := range r.DynamicAllowed {
		if strings.Contains(filepath.ToSlash(path), allowed) {
			return ""
		}
	}
	return "builds a table name at run time; scope it by org and add a cross-tenant test"
}

// Scan fails t for every bad statement in the Go files under roots, test files
// aside. It also fails when fewer than min statements on owned tables are
// found: a scan that finds almost nothing is broken, not clean.
func (r Rules) Scan(t testing.TB, min int, roots ...string) {
	t.Helper()
	if len(r.Tables) == 0 {
		t.Fatal("sqllint: no owned tables")
	}
	ownedRef := r.ownedRef()
	var checked int
	fset := token.NewFileSet()
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				sql, err := strconv.Unquote(lit.Value)
				if err != nil {
					return true
				}
				if why := r.DynamicProblem(path, sql); why != "" {
					t.Errorf("%s: %s:\n%s", fset.Position(lit.Pos()), why, strings.TrimSpace(sql))
				}
				if !ownedRef.MatchString(sql) {
					return true
				}
				checked++
				if why := r.Problem(sql); why != "" {
					t.Errorf("%s: %s:\n%s", fset.Position(lit.Pos()), why, strings.TrimSpace(sql))
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < min {
		t.Errorf("only %d SQL statements on owned tables were found", checked)
	}
}
