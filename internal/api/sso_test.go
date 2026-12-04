package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// fakeIdP is a minimal OpenID Connect provider: it signs whoever is set
// in claims in at once, and checks the client secret and PKCE verifier.
type fakeIdP struct {
	t      *testing.T
	srv    *httptest.Server
	key    *rsa.PrivateKey
	now    func() time.Time
	mu     sync.Mutex
	claims map[string]any
	codes  map[string]idpCode
}

type idpCode struct{ nonce, challenge, redirect string }

func newFakeIdP(t *testing.T, now func() time.Time) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{t: t, key: key, now: now, codes: map[string]idpCode{}}
	m := http.NewServeMux()
	m.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		u := f.srv.URL
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": u, "authorization_endpoint": u + "/authorize", "token_endpoint": u + "/token", "jwks_uri": u + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"}, "code_challenge_methods_supported": []string{"S256"},
		})
	})
	m.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	m.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != "dnserv" || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" {
			http.Error(w, "bad request", 400)
			return
		}
		code := "c" + q.Get("state")[:8]
		f.mu.Lock()
		f.codes[code] = idpCode{q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri")}
		f.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	m.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		id, secret, _ := r.BasicAuth()
		if id == "" {
			id, secret = r.Form.Get("client_id"), r.Form.Get("client_secret")
		}
		f.mu.Lock()
		c, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		claims := map[string]any{}
		for k, v := range f.claims {
			claims[k] = v
		}
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !ok || id != "dnserv" || secret != "s3cret" || c.redirect != r.Form.Get("redirect_uri") ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		now := f.now()
		claims["iss"], claims["aud"], claims["nonce"] = f.srv.URL, "dnserv", c.nonce
		claims["iat"], claims["exp"] = now.Unix(), now.Add(5*time.Minute).Unix()
		sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: f.key, KeyID: "k1"}}, nil)
		payload, _ := json.Marshal(claims)
		jws, _ := sig.Sign(payload)
		tok, _ := jws.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": tok})
	})
	f.srv = httptest.NewServer(m)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIdP) as(claims map[string]any) {
	f.mu.Lock()
	f.claims = claims
	f.mu.Unlock()
}

// ssoSignIn runs the whole flow in a fresh browser and returns it with
// the page the browser ended on.
func (e *env) ssoSignIn() (*client, string) {
	e.t.Helper()
	c := e.client()
	resp, err := c.http.Get(e.srv.URL + "/api/v1/auth/sso/start")
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	u := resp.Request.URL
	return c, u.Path + "#" + u.Fragment
}

func (c *client) stage() string {
	var me struct {
		SignedIn bool   `json:"signed_in"`
		Stage    string `json:"stage"`
	}
	c.want(200, "GET", "/api/v1/auth/me", nil, &me)
	return me.Stage
}

func TestSingleSignOn(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin()
	idp := newFakeIdP(t, func() time.Time { return e.now })

	var info struct{ Enabled bool }
	admin.want(200, "GET", "/api/v1/auth/sso", nil, &info)
	if info.Enabled {
		t.Fatal("sso on before setup")
	}
	cfg := map[string]any{"name": "Example", "issuer": idp.srv.URL, "client_id": "dnserv", "client_secret": "s3cret",
		"redirect_url": e.srv.URL + "/api/v1/auth/sso/callback"}
	admin.want(400, "PUT", "/api/v1/sso", map[string]any{"issuer": "http://idp.example.com", "client_id": "x", "redirect_url": e.srv.URL + "/api/v1/auth/sso/callback"}, nil)
	var test struct{ OK bool }
	admin.want(200, "POST", "/api/v1/sso/test", cfg, &test)
	if !test.OK {
		t.Fatal("discovery test failed")
	}
	var view map[string]any
	admin.want(200, "PUT", "/api/v1/sso", cfg, &view)
	if view["has_secret"] != true || view["client_secret"] != nil {
		t.Fatalf("view: %v", view)
	}
	// Viewers and anyone signed out can't read the config.
	e.client().want(401, "GET", "/api/v1/sso", nil, nil)

	// Nobody called bob yet: refused.
	idp.as(map[string]any{"sub": "b-1", "email": "bob@example.com", "email_verified": true})
	if _, end := e.ssoSignIn(); !strings.Contains(end, "sso-error=") {
		t.Fatalf("unknown user ended on %s", end)
	}
	var bob struct{ ID string }
	admin.want(201, "POST", "/api/v1/users", map[string]any{"username": "bob@example.com", "password": pw, "role": "viewer"}, &bob)

	// An email the provider hasn't verified doesn't match.
	idp.as(map[string]any{"sub": "b-1", "email": "bob@example.com", "email_verified": false})
	if _, end := e.ssoSignIn(); !strings.Contains(end, "sso-error=") {
		t.Fatalf("unverified email ended on %s", end)
	}

	// Verified: signed in, and still asked to set up DNServ's own MFA.
	idp.as(map[string]any{"sub": "b-1", "email": "bob@example.com", "email_verified": true})
	c, end := e.ssoSignIn()
	if end != "/#" {
		t.Fatalf("ended on %s", end)
	}
	if s := c.stage(); s != "enroll" {
		t.Fatalf("stage %q, want enroll", s)
	}
	var users struct {
		Users []struct {
			Username string
			SSO      bool `json:"sso"`
		}
	}
	admin.want(200, "GET", "/api/v1/users", nil, &users)
	for _, u := range users.Users {
		if u.Username == "bob@example.com" && !u.SSO {
			t.Fatal("bob not linked")
		}
	}

	// Linked by subject: a changed email still finds bob. With the
	// provider trusted for MFA, the sign-in is complete.
	cfg["trust_mfa"] = true
	delete(cfg, "client_secret") // keeps the saved one
	admin.want(200, "PUT", "/api/v1/sso", cfg, nil)
	idp.as(map[string]any{"sub": "b-1", "email": "robert@example.com", "email_verified": true})
	c, end = e.ssoSignIn()
	if s := c.stage(); s != "full" {
		t.Fatalf("stage %q, want full (ended on %s)", s, end)
	}

	// Someone else at the provider claiming bob's name doesn't get in.
	idp.as(map[string]any{"sub": "evil", "preferred_username": "bob@example.com"})
	if _, end := e.ssoSignIn(); !strings.Contains(end, "sso-error=") {
		t.Fatalf("second account for bob ended on %s", end)
	}

	// New accounts from an allowed domain, as viewers.
	cfg["auto_create"], cfg["domains"] = true, []string{"Example.org"}
	admin.want(200, "PUT", "/api/v1/sso", cfg, nil)
	idp.as(map[string]any{"sub": "c-1", "email": "cat@example.org", "email_verified": true})
	c, _ = e.ssoSignIn()
	if s := c.stage(); s != "full" {
		t.Fatalf("new account stage %q", s)
	}
	if u := e.api.Store.State().UserByName("cat@example.org"); u == nil || u.Role != "viewer" {
		t.Fatalf("auto-created user: %+v", u)
	}
	idp.as(map[string]any{"sub": "d-1", "email": "dog@elsewhere.com", "email_verified": true})
	if _, end := e.ssoSignIn(); !strings.Contains(end, "sso-error=") {
		t.Fatalf("other domain ended on %s", end)
	}

	// Turned-off accounts can't use it.
	off := true
	admin.want(200, "PATCH", "/api/v1/users/"+bob.ID, map[string]any{"disabled": off}, nil)
	idp.as(map[string]any{"sub": "b-1"})
	if _, end := e.ssoSignIn(); !strings.Contains(end, "sso-error=") {
		t.Fatalf("disabled user ended on %s", end)
	}

	// A callback that wasn't started here is refused.
	stranger := e.client()
	resp, err := stranger.http.Get(e.srv.URL + "/api/v1/auth/sso/callback?code=x&state=forged")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(resp.Request.URL.Fragment, "sso-error=") {
		t.Fatalf("forged callback ended on %s", resp.Request.URL)
	}

	// Unlink, then turn it off.
	admin.want(204, "DELETE", "/api/v1/users/"+bob.ID+"/sso", nil, nil)
	if e.api.Store.State().Users[bob.ID].SSOSubject != "" {
		t.Fatal("still linked")
	}
	admin.want(200, "DELETE", "/api/v1/sso", nil, nil)
	admin.want(200, "GET", "/api/v1/auth/sso", nil, &info)
	if info.Enabled {
		t.Fatal("sso still on")
	}
}
