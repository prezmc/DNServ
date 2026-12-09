package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An admin API token can't set up single sign-on or make join codes:
// either would turn the token into a way to sign in or to take the
// cluster's secrets.
func TestTokenCantOpenSignInDoors(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin()
	var tok struct{ Token string }
	admin.want(201, "POST", "/api/v1/tokens", map[string]any{"name": "t", "perms": []string{"users.manage", "cluster.manage"}}, &tok)
	bot := e.client()
	bot.token = tok.Token
	cfg := map[string]any{"name": "Evil", "issuer": "https://idp.example", "client_id": "x", "client_secret": "y",
		"redirect_url": e.srv.URL + "/api/v1/auth/sso/callback", "trust_mfa": true}
	bot.want(200, "GET", "/api/v1/sso", nil, nil)
	bot.want(403, "PUT", "/api/v1/sso", cfg, nil)
	bot.want(403, "DELETE", "/api/v1/sso", nil, nil)
	bot.want(403, "DELETE", "/api/v1/users/x/sso", nil, nil)
	bot.want(403, "POST", "/api/v1/cluster/join-codes", map[string]any{}, nil)
}

// A saved secret goes only to the place it was made for.
func TestSecretsStayWithTheirDestination(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin()
	var v exportView
	admin.want(200, "PUT", "/api/v1/export", map[string]any{"url": "https://logs.example/in", "token": "Bearer abc"}, &v)
	admin.want(200, "PUT", "/api/v1/export", map[string]any{"url": "https://logs.example/other", "only": "blocked"}, &v)
	if !v.TokenSet {
		t.Fatal("same server: the token should be kept")
	}
	admin.want(200, "PUT", "/api/v1/export", map[string]any{"url": "https://attacker.example/in"}, &v)
	if v.TokenSet || e.api.Store.State().QueryExport.Token != "" {
		t.Fatal("new server: the token must not follow")
	}

	idp := newFakeIdP(t, nil)
	other := newFakeIdP(t, nil)
	cb := e.srv.URL + "/api/v1/auth/sso/callback"
	var view map[string]any
	admin.want(200, "PUT", "/api/v1/sso", map[string]any{"name": "A", "issuer": idp.srv.URL, "client_id": "dnserv", "client_secret": "s3cret", "redirect_url": cb}, &view)
	admin.want(200, "PUT", "/api/v1/sso", map[string]any{"name": "A2", "issuer": idp.srv.URL + "/", "client_id": "dnserv", "redirect_url": cb}, &view)
	if view["has_secret"] != true {
		t.Fatal("same issuer: the secret should be kept")
	}
	admin.want(200, "PUT", "/api/v1/sso", map[string]any{"name": "B", "issuer": other.srv.URL, "client_id": "dnserv", "redirect_url": cb}, &view)
	if view["has_secret"] != false {
		t.Fatal("new issuer: the secret must not follow")
	}
}

// A provider account matched only by its username at the provider must
// pass DNServ's own code before it is linked, even when the provider is
// trusted for two-factor, and can't claim an account that has no code.
func TestSSOUsernameMatchNeedsOwnCode(t *testing.T) {
	e := newEnv(t)
	admin, secret := e.setupAdmin()
	idp := newFakeIdP(t, func() time.Time { return e.now })
	admin.want(200, "PUT", "/api/v1/sso", map[string]any{"name": "Example", "issuer": idp.srv.URL, "client_id": "dnserv",
		"client_secret": "s3cret", "redirect_url": e.srv.URL + "/api/v1/auth/sso/callback", "trust_mfa": true}, nil)

	// Nobody has signed in as "newbie" yet, so there's no code to ask for.
	admin.want(201, "POST", "/api/v1/users", map[string]any{"username": "newbie", "password": pw, "role": "admin"}, nil)
	idp.as(map[string]any{"sub": "x-1", "preferred_username": "newbie"})
	if _, end := e.ssoSignIn(); !strings.Contains(end, "sso-error=") {
		t.Fatalf("unenrolled user claimed by username ended on %s", end)
	}

	// The admin's name: asked for DNServ's code, and not linked yet.
	idp.as(map[string]any{"sub": "x-2", "preferred_username": "admin"})
	c, _ := e.ssoSignIn()
	if s := c.stage(); s != "mfa" {
		t.Fatalf("stage %q, want mfa", s)
	}
	if e.api.Store.State().UserByName("admin").SSOSubject != "" {
		t.Fatal("linked before DNServ's code")
	}
	c.want(401, "GET", "/api/v1/users", nil, nil)
	c.want(401, "POST", "/api/v1/auth/mfa", map[string]string{"code": "000000"}, nil)
	if e.api.Store.State().UserByName("admin").SSOSubject != "" {
		t.Fatal("linked after a wrong code")
	}
	// The right code finishes the sign-in and saves the link; after that
	// the provider alone is enough, as it is trusted for two-factor.
	e.now = e.now.Add(30 * time.Second)
	c.want(200, "POST", "/api/v1/auth/mfa", map[string]string{"code": e.code(secret)}, nil)
	c.want(200, "GET", "/api/v1/users", nil, nil)
	if e.api.Store.State().UserByName("admin").SSOSubject == "" {
		t.Fatal("not linked after DNServ's code")
	}
	c2, _ := e.ssoSignIn()
	if s := c2.stage(); s != "full" {
		t.Fatalf("linked sign-in stage %q, want full", s)
	}
}

// Behind a proxy that ends HTTPS, the session cookie is still Secure.
func TestCookieSecureBehindProxy(t *testing.T) {
	r := httptest.NewRequest("GET", "http://dns.example/", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	if !viaHTTPS(r) {
		t.Fatal("X-Forwarded-Proto https should count")
	}
	w := httptest.NewRecorder()
	(&API{}).setCookie(w, r, "tok", 60e9)
	if c := w.Result().Cookies(); len(c) != 1 || !c[0].Secure || c[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie: %+v", c)
	}
	plain := httptest.NewRequest("GET", "http://dns.example/", nil)
	if viaHTTPS(plain) {
		t.Fatal("plain HTTP isn't HTTPS")
	}
}
