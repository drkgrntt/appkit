package oauth_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/drkgrntt/appkit/mcpauth"
	"github.com/drkgrntt/appkit/oauth"
)

func orgResource(org uuid.UUID) string { return base + mcpauth.OrgPath(org) }

// orgValues is an authorization request for one org's address.
func orgValues(client string, org uuid.UUID) (url.Values, string) {
	verifier, challenge := pkce()
	v := authValues(client, claude, challenge)
	v.Set("resource", orgResource(org))
	return v, verifier
}

func TestOrgMetadata(t *testing.T) {
	w := newWorld(t, true)
	// Nothing is looked up, so a made-up org answers as a real one does.
	for _, org := range []uuid.UUID{w.org, w.org2, uuid.New()} {
		path := oauth.ResourcePath + mcpauth.OrgPath(org)
		if !oauth.Public(path) {
			t.Errorf("%s is not public", path)
		}
		res, body := w.do(req{method: "GET", path: path, origin: "none"})
		m := decode(t, body)
		servers, _ := m["authorization_servers"].([]any)
		if res.StatusCode != 200 || m["resource"] != orgResource(org) || m["resource_name"] != "testapp" ||
			len(servers) != 1 || servers[0] != base {
			t.Errorf("%s: %d %s", path, res.StatusCode, body)
		}
		for _, name := range []string{"Acme", "Other Co"} {
			if strings.Contains(body, name) {
				t.Errorf("metadata names an org: %s", body)
			}
		}
	}
	// /mcp's is as it was.
	for _, path := range []string{oauth.ResourcePath, oauth.ResourcePath + "/mcp"} {
		if _, body := w.do(req{method: "GET", path: path, origin: "none"}); decode(t, body)["resource"] != base+"/mcp" {
			t.Errorf("%s: %s", path, body)
		}
	}
	res, _ := w.do(req{method: "GET", path: oauth.ResourcePath + "/mcp/o/nope", origin: "none"})
	if res.StatusCode != 404 {
		t.Errorf("not an org: %d", res.StatusCode)
	}
	// Addresses a client may try and that don't exist are public, so 404.
	for _, path := range []string{oauth.ServerPath + mcpauth.OrgPath(w.org), "/.well-known/openid-configuration" + mcpauth.OrgPath(w.org)} {
		if !oauth.Public(path) {
			t.Errorf("%s is not public", path)
		}
	}
	for _, path := range []string{oauth.ResourcePath + "/mcp/o/nope", oauth.ResourcePath + mcpauth.OrgPath(w.org) + "/x", "/x" + mcpauth.OrgPath(w.org), mcpauth.OrgPath(w.org)} {
		if oauth.Public(path) {
			t.Errorf("%s is public", path)
		}
	}

	none := newWorld(t, false)
	if res, _ := none.do(req{method: "GET", path: oauth.ResourcePath + mcpauth.OrgPath(w.org), origin: "none"}); res.StatusCode != 404 {
		t.Errorf("with no orgs: %d", res.StatusCode)
	}
}

func TestConsentForAnOrgAddressIsThatOrg(t *testing.T) {
	w := newWorld(t, true)
	// The owner of two orgs gets no picker.
	w.join(w.owner, w.org2, "owner")
	client := w.register("Claude", claude)
	v, verifier := orgValues(client, w.org2)
	res, page := w.authorize(w.owner, v)
	if res.StatusCode != 200 || !strings.Contains(page, "Other Co") || strings.Contains(page, "Acme") ||
		strings.Contains(page, "<select") || strings.Contains(page, `name="org_id"`) || !strings.Contains(page, `value="allow"`) {
		t.Fatalf("consent page: %d %s", res.StatusCode, page)
	}
	// The post carries no org_id: the org is the address's.
	v.Set("decision", "allow")
	res, body := w.consent(w.owner, v)
	if res.StatusCode != 303 {
		t.Fatalf("consent: %d %s", res.StatusCode, body)
	}
	_, q := location(t, res)
	c := connection{client, claude, q.Get("code"), verifier}
	form := c.codeForm()
	form.Set("resource", orgResource(w.org2))
	p := w.token(form)
	if p.status != 200 {
		t.Fatalf("exchange: %d %s", p.status, p.err)
	}
	g, err := w.use(p.access)
	if err != nil || g.OrgID != w.org2 {
		t.Fatalf("grant for %v, %v", g.OrgID, err)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {p.refresh}, "client_id": {client}, "resource": {orgResource(w.org2)}}
	if next := w.token(refresh); next.status != 200 {
		t.Errorf("refresh: %d %s", next.status, next.err)
	}
}

// Nobody gets a grant through an address of an org they don't own, and the
// answer says nothing about the org.
func TestConsentForAnotherOrgsAddressIsRefused(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("Claude", claude)
	var pages []string
	for name, c := range map[string]struct{ user, org uuid.UUID }{
		"another org":   {w.owner, w.org2},
		"no such org":   {w.owner, uuid.New()},
		"only a member": {w.member, w.org},
		"demo":          {w.demo, w.demoOrg},
	} {
		v, _ := orgValues(client, c.org)
		res, page := w.authorize(c.user, v)
		if res.StatusCode != 403 || strings.Contains(page, `value="allow"`) || strings.Contains(page, "<select") ||
			strings.Contains(page, "Other Co") || strings.Contains(page, "Demo Co") {
			t.Errorf("%s: page %d %s", name, res.StatusCode, page)
		}
		if c.user == w.owner {
			pages = append(pages, strings.NewReplacer(v.Get("code_challenge"), "", c.org.String(), "").Replace(page))
		}
		// With no org_id, and with one the user does own.
		for _, sent := range []uuid.UUID{uuid.Nil, c.org, w.org} {
			v.Set("decision", "allow")
			v.Del("org_id")
			if sent != uuid.Nil {
				v.Set("org_id", sent.String())
			}
			if res, body := w.consent(c.user, v); res.StatusCode != 403 {
				t.Errorf("%s, org_id %s: %d %s", name, sent, res.StatusCode, body)
			}
		}
	}
	if len(pages) != 2 || pages[0] != pages[1] {
		t.Errorf("a real org and a made-up one look different: %q", pages)
	}
	if n := w.count(`SELECT count(*) FROM oauth_grants`); n != 0 {
		t.Errorf("%d grants made", n)
	}
}

func TestAForgedOrgIDCannotChangeTheAddressesOrg(t *testing.T) {
	w := newWorld(t, true)
	w.join(w.owner, w.org2, "owner")
	client := w.register("Claude", claude)
	for name, sent := range map[string]string{"another owned org": w.org2.String(), "not an id": "x"} {
		v, _ := orgValues(client, w.org)
		v.Set("decision", "allow")
		v.Set("org_id", sent)
		if res, body := w.consent(w.owner, v); res.StatusCode != 403 {
			t.Errorf("%s: %d %s", name, res.StatusCode, body)
		}
	}
	if n := w.count(`SELECT count(*) FROM oauth_grants`); n != 0 {
		t.Errorf("%d grants made", n)
	}
}

func TestUnknownOrgResources(t *testing.T) {
	w := newWorld(t, true)
	client := w.register("Claude", claude)
	for _, resource := range []string{
		base + "/mcp/", base + "/mcp/o/", base + "/mcp/o/nope", orgResource(w.org) + "/",
		base + "/mcp/o/" + strings.ToUpper(w.org.String()), "https://evil.example" + mcpauth.OrgPath(w.org),
	} {
		v, _ := orgValues(client, w.org)
		v.Set("resource", resource)
		res, _ := w.authorize(w.owner, v)
		if res.StatusCode != 303 {
			t.Errorf("%s: %d", resource, res.StatusCode)
			continue
		}
		if _, q := location(t, res); q.Get("error") != "invalid_target" {
			t.Errorf("%s: %v", resource, q)
		}
	}
	none := newWorld(t, false)
	v, _ := orgValues(none.register("Claude", claude), w.org)
	res, _ := none.authorize(none.owner, v)
	if _, q := location(t, res); q.Get("error") != "invalid_target" {
		t.Errorf("with no orgs: %v", q)
	}
}

// A token request may not name an org the grant is not for, and a refusal
// spends nothing.
func TestTokenRequestForAnotherOrgsAddress(t *testing.T) {
	w := newWorld(t, true)
	c := w.allow(w.owner, w.org, claude, false)
	form := c.codeForm()
	form.Set("resource", orgResource(w.org2))
	if p := w.token(form); p.status != 400 || p.err != "invalid_target" {
		t.Errorf("exchange: %d %s", p.status, p.err)
	}
	// A grant made without naming the org can name its own.
	form.Set("resource", orgResource(w.org))
	p := w.token(form)
	if p.status != 200 {
		t.Fatalf("exchange: %d %s", p.status, p.err)
	}
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {p.refresh}, "client_id": {c.client}, "resource": {orgResource(w.org2)}}
	if got := w.token(refresh); got.status != 400 || got.err != "invalid_target" {
		t.Errorf("refresh: %d %s", got.status, got.err)
	}
	refresh.Del("resource")
	if got := w.token(refresh); got.status != 200 {
		t.Errorf("refresh after a refusal: %d %s", got.status, got.err)
	}

	none := newWorld(t, false)
	form = none.allow(none.owner, uuid.Nil, claude, false).codeForm()
	form.Set("resource", orgResource(w.org))
	if p := none.token(form); p.status != 400 || p.err != "invalid_target" {
		t.Errorf("with no orgs: %d %s", p.status, p.err)
	}
}

func TestSettingsShowsTheOrgsOwnAddress(t *testing.T) {
	w := newWorld(t, true)
	_, body := w.do(req{method: "GET", path: "/section", user: w.owner, org: w.org, origin: "none"})
	if !strings.Contains(body, "<code>"+orgResource(w.org)+"</code>") || !strings.Contains(body, "Acme") ||
		!strings.Contains(body, "Each organization has its own address") {
		t.Errorf("section: %s", body)
	}
	none := newWorld(t, false)
	_, body = none.do(req{method: "GET", path: "/section", user: none.owner, origin: "none"})
	if !strings.Contains(body, "<code>"+base+"/mcp</code>") || strings.Contains(body, "organization") {
		t.Errorf("with no orgs: %s", body)
	}
}
