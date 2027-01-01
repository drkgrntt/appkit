package ui

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/a-h/templ"

	"github.com/drkgrntt/appkit/theme"
)

const own = ":root { --accent: red; }\n"

func assets(t *testing.T) Assets {
	t.Helper()
	return WithBase(fstest.MapFS{
		"static/css/app.css":   {Data: []byte(own)},
		"static/css/other.css": {Data: []byte("p {}")},
		"static/js/app.js":     {Data: []byte("1")},
	}, "static/css/app.css")
}

func TestStylesheetIsTheBaseThenTheAppsRules(t *testing.T) {
	a := assets(t)
	want := BaseCSS + "\n" + own

	read, err := a.ReadFile("static/css/app.css")
	if err != nil || string(read) != want {
		t.Fatalf("ReadFile: %v, %d bytes, want %d", err, len(read), len(want))
	}
	// A caller that changes what it read must not change the next read.
	read[0] = 'X'
	if again, _ := a.ReadFile("static/css/app.css"); string(again) != want {
		t.Error("ReadFile handed out its own copy")
	}

	// The way the apps serve it: a sub tree, over HTTP.
	sub, err := fs.Sub(a, "static")
	if err != nil {
		t.Fatal(err)
	}
	f, err := http.FS(sub).Open("/css/app.css")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() != int64(len(want)) {
		t.Fatalf("Stat: %v, size %v, want %d", err, info, len(want))
	}
	if _, err := f.Seek(3, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if rest, _ := io.ReadAll(f); string(rest) != want[3:] {
		t.Error("reading after a seek gave the wrong bytes")
	}
}

func TestOtherFilesAreUntouched(t *testing.T) {
	a := assets(t)
	// TestFS checks that listings, sizes and reads all agree.
	if err := fstest.TestFS(a, "static/css/app.css", "static/css/other.css", "static/js/app.js"); err != nil {
		t.Fatal(err)
	}
	if got, err := a.ReadFile("static/css/other.css"); err != nil || string(got) != "p {}" {
		t.Errorf("other.css = %q, %v", got, err)
	}
	if _, err := a.Open("static/css/missing.css"); err == nil {
		t.Error("opened a file that is not there")
	}
}

func TestWithBasePanicsOnAWrongName(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("no panic")
		}
	}()
	WithBase(fstest.MapFS{}, "static/css/app.css")
}

// The accent belongs to each app, so the base must use it and never set it.
func TestBaseLeavesTheAccentToTheApp(t *testing.T) {
	for _, name := range []string{"--accent:", "--accent-soft:", "--accent-text:"} {
		if strings.Contains(BaseCSS, name) {
			t.Errorf("base.css sets %s", name)
		}
	}
	// The CSP allows only this site's files.
	for _, bad := range []string{"@import", "url("} {
		if strings.Contains(BaseCSS, bad) {
			t.Errorf("base.css has %s", bad)
		}
	}
}

func render(t *testing.T, ctx context.Context, c templ.Component) string {
	t.Helper()
	var b strings.Builder
	if err := c.Render(ctx, &b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestThemePickerMarksTheChoice(t *testing.T) {
	for choice, pressed := range map[string]string{"": "System", "light": "Light", "dark": "Dark"} {
		out := render(t, theme.With(context.Background(), choice), ThemePicker())
		if !strings.Contains(out, `action="`+theme.Path+`"`) || strings.Contains(out, "style=") {
			t.Fatalf("picker = %s", out)
		}
		if got := strings.Count(out, `aria-pressed="true"`); got != 1 {
			t.Fatalf("%q: %d pressed", choice, got)
		}
		if !strings.Contains(out, `aria-pressed="true">`+pressed+`</button>`) {
			t.Errorf("%q: %s is not pressed: %s", choice, pressed, out)
		}
	}
}

func TestSettingsLinkIsCurrentUnderSettings(t *testing.T) {
	for active, current := range map[string]bool{"/settings": true, "/account": true, "/tokens": true, "/": false, "/leads": false} {
		out := render(t, context.Background(), SettingsLink(active, "/account", "/tokens"))
		if got := strings.Contains(out, `aria-current="page"`); got != current || !strings.Contains(out, `href="/settings"`) {
			t.Errorf("active %q: %s", active, out)
		}
	}
}
