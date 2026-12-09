package api

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/prezmc/dnserv/internal/auth"
	"github.com/prezmc/dnserv/internal/store"
)

// Single sign-on with an OpenID Connect provider: the authorization code
// flow with PKCE, a nonce, and a short-lived cookie holding the flow's
// state, so the callback can land on any node.

const (
	ssoCookie   = "dnserv_sso"
	ssoCallback = "/api/v1/auth/sso/callback"
	ssoFlowTTL  = 10 * time.Minute
)

func (a *API) ssoRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/auth/sso", a.ssoInfo)
	m.HandleFunc("GET /api/v1/auth/sso/start", a.ssoStart)
	m.HandleFunc("GET "+ssoCallback, a.ssoFinish)
	m.HandleFunc("GET /api/v1/sso", a.authed(store.PermUsers, a.getSSO))
	m.HandleFunc("PUT /api/v1/sso", a.authed(store.PermUsers, a.putSSO))
	m.HandleFunc("DELETE /api/v1/sso", a.authed(store.PermUsers, a.deleteSSO))
	m.HandleFunc("POST /api/v1/sso/test", a.authed(store.PermUsers, a.testSSO))
	m.HandleFunc("DELETE /api/v1/users/{id}/sso", a.authed(store.PermUsers, a.unlinkSSO))
}

// ssoCache keeps one provider's discovery result for an hour.
type ssoCache struct {
	mu      sync.Mutex
	issuer  string
	p       *oidc.Provider
	fetched time.Time
}

// ssoHTTP is the client for talking to the provider.
var ssoHTTP = &http.Client{Timeout: 10 * time.Second}

func (a *API) ssoProvider(ctx context.Context, issuer string) (*oidc.Provider, error) {
	a.sso.mu.Lock()
	defer a.sso.mu.Unlock()
	if a.sso.p != nil && a.sso.issuer == issuer && time.Since(a.sso.fetched) < time.Hour {
		return a.sso.p, nil
	}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, ssoHTTP), issuer)
	if err != nil {
		return nil, err
	}
	a.sso.issuer, a.sso.p, a.sso.fetched = issuer, p, time.Now()
	return p, nil
}

func ssoOAuth(c *store.SSOConfig, p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: c.RedirectURL, Scopes: []string{oidc.ScopeOpenID, "email", "profile"}}
}

// ssoInfo tells the sign-in page whether to show the button.
func (a *API) ssoInfo(w http.ResponseWriter, _ *http.Request) {
	c := a.Store.State().SSO
	if c == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "name": c.Name})
}

// ssoFlow is what the flow cookie holds between start and callback.
type ssoFlow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"`
}

func (a *API) ssoStart(w http.ResponseWriter, r *http.Request) {
	c := a.Store.State().SSO
	if c == nil {
		ssoFail(w, r, "single sign-on isn't set up")
		return
	}
	// The flow cookie must be set on the host the provider sends people
	// back to, so start there.
	cb, _ := url.Parse(c.RedirectURL)
	if !strings.EqualFold(cb.Host, r.Host) {
		http.Redirect(w, r, cb.Scheme+"://"+cb.Host+"/api/v1/auth/sso/start", http.StatusFound)
		return
	}
	p, err := a.ssoProvider(r.Context(), c.Issuer)
	if err != nil {
		a.Log.Warn("single sign-on: provider unreachable", "issuer", c.Issuer, "err", err)
		ssoFail(w, r, "couldn't reach "+c.Name+"; try again, or sign in with your password")
		return
	}
	f := ssoFlow{State: auth.RandomID(24), Nonce: auth.RandomID(24), Verifier: oauth2.GenerateVerifier(), Expires: a.now().Add(ssoFlowTTL).Unix()}
	b, _ := json.Marshal(f)
	http.SetCookie(w, &http.Cookie{
		Name: ssoCookie, Value: base64.RawURLEncoding.EncodeToString(b), Path: "/api/v1/auth/sso/",
		HttpOnly: true, Secure: cb.Scheme == "https", SameSite: http.SameSiteLaxMode, MaxAge: int(ssoFlowTTL / time.Second),
	})
	http.Redirect(w, r, ssoOAuth(c, p).AuthCodeURL(f.State, oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)), http.StatusFound)
}

// ssoFail sends the browser back to the sign-in page with a message.
func ssoFail(w http.ResponseWriter, r *http.Request, msg string) {
	http.Redirect(w, r, "/#sso-error="+url.QueryEscape(msg), http.StatusSeeOther)
}

// ssoClaims are the ID token claims DNServ reads.
type ssoClaims struct {
	Email             string `json:"email"`
	EmailVerified     *bool  `json:"email_verified"`
	PreferredUsername string `json:"preferred_username"`
}

func (a *API) ssoFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	ipKey := "ip:" + ip
	if ok, wait := a.Throttle.Allowed(ipKey); !ok {
		ssoFail(w, r, fmt.Sprintf("too many failed sign-ins; try again in %s", wait.Round(time.Second)))
		return
	}
	fail := func(msg string, err error) {
		if err != nil {
			// The error can carry text from the provider: one line only.
			a.Log.Warn("single sign-on failed", "err", oneLine(err.Error()), "ip", ip)
		}
		a.Throttle.Fail(ipKey)
		ssoFail(w, r, msg)
	}
	c := a.Store.State().SSO
	// The flow cookie is used once. It is cleared with the attributes it
	// was set with (Secure when the callback is HTTPS).
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: "", Path: "/api/v1/auth/sso/", MaxAge: -1, HttpOnly: true,
		Secure: r.TLS != nil || (c != nil && strings.HasPrefix(c.RedirectURL, "https://")), SameSite: http.SameSiteLaxMode})
	if c == nil {
		ssoFail(w, r, "single sign-on isn't set up")
		return
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		msg := c.Name + " didn't sign you in"
		if d := q.Get("error_description"); d != "" {
			msg += ": " + truncateRunes(d, 200)
		} else if e == "access_denied" {
			msg += " (access was denied)"
		}
		ssoFail(w, r, msg)
		return
	}
	var f ssoFlow
	ck, err := r.Cookie(ssoCookie)
	if err == nil {
		var b []byte
		if b, err = base64.RawURLEncoding.DecodeString(ck.Value); err == nil {
			err = json.Unmarshal(b, &f)
		}
	}
	if err != nil || f.State == "" || a.now().Unix() > f.Expires ||
		subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(f.State)) != 1 {
		fail("the sign-in took too long or was started elsewhere; try again", err)
		return
	}
	p, err := a.ssoProvider(r.Context(), c.Issuer)
	if err != nil {
		fail("couldn't reach "+c.Name+"; try again", err)
		return
	}
	ctx := oidc.ClientContext(r.Context(), ssoHTTP)
	tok, err := ssoOAuth(c, p).Exchange(ctx, q.Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil {
		fail(c.Name+" didn't accept the sign-in; check the client ID and secret", err)
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		fail(c.Name+" sent no ID token", nil)
		return
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: c.ClientID, Now: a.now}).Verify(ctx, raw)
	if err != nil {
		fail("the sign-in from "+c.Name+" couldn't be checked", err)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(f.Nonce)) != 1 {
		fail("the sign-in from "+c.Name+" couldn't be checked", errors.New("nonce mismatch"))
		return
	}
	var cl ssoClaims
	if err := idt.Claims(&cl); err != nil {
		fail("the sign-in from "+c.Name+" couldn't be read", err)
		return
	}
	u, pending, msg, err := a.ssoUser(c, store.SSOSubject(c.Issuer, idt.Subject), cl)
	if u == nil {
		fail(msg, err)
		return
	}
	a.Throttle.Succeed(ipKey)
	stage, ttl := auth.StageFull, auth.AbsoluteTTL
	switch {
	case pending != "":
		// Matched only by the provider's username, which isn't proof:
		// DNServ's own second step must pass before the link is saved,
		// even when the provider is trusted for MFA.
		stage, ttl = auth.StageMFA, auth.PendingTTL
	case c.TrustMFA:
	case u.MFAEnrolled():
		stage, ttl = auth.StageMFA, auth.PendingTTL
	default:
		stage, ttl = auth.StageEnroll, auth.PendingTTL
	}
	token, _ := a.Sessions.CreateSSO(u.ID, stage, ip, r.UserAgent(), pending)
	a.setCookie(w, r, token, ttl)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ssoLinkPending saves a single sign-on link that waited for DNServ's
// own second step (see ssoUser), once that step has passed.
func (a *API) ssoLinkPending(s *auth.Session, u *store.User) {
	if s == nil || s.Link == "" || u.SSOSubject != "" {
		return
	}
	st := a.Store.State()
	if st.SSO == nil || !strings.HasPrefix(s.Link, st.SSO.Issuer+" ") || st.UserBySSO(s.Link) != nil {
		return
	}
	if _, err := a.Store.Apply(store.NewCommand(store.OpUserSSOLink, u.Username, store.UserSSOLink{ID: u.ID, Subject: s.Link})); err != nil && a.Log != nil {
		a.Log.Warn("could not save the single sign-on link", "user_id", oneLine(u.ID), "err", oneLine(err.Error()))
	}
}

// ssoUser finds (or, when allowed, creates) the user for a provider
// account, and ties the account to them the first time. A user is
// matched by a verified email equal to their DNServ username, which links
// at once. A match by the provider's username only (Microsoft's
// preferred_username) isn't proof of anything, since many providers let
// people change it: then pending is the subject to link once the person
// has also passed DNServ's own second step, and the user must have one.
func (a *API) ssoUser(c *store.SSOConfig, subject string, cl ssoClaims) (u *store.User, pending, msg string, err error) {
	st := a.Store.State()
	notAllowed := "your " + c.Name + " account isn't allowed to sign in here; ask an admin to add a DNServ user named after your email address"
	u = st.UserBySSO(subject)
	verified := cl.EmailVerified != nil && *cl.EmailVerified && strings.Contains(cl.Email, "@")
	if u == nil {
		byEmail := false
		if verified {
			if u = st.UserByName(cl.Email); u != nil {
				byEmail = true
			}
		}
		if u == nil && cl.PreferredUsername != "" {
			u = st.UserByName(cl.PreferredUsername)
		}
		if u != nil && u.SSOSubject != "" && sameIssuer(u.SSOSubject, subject) {
			// Already tied to a different account at this provider.
			return nil, "", notAllowed, fmt.Errorf("user %q is linked to another account", u.Username)
		}
		if u == nil && c.AutoCreate && verified {
			dom := strings.ToLower(cl.Email[strings.LastIndex(cl.Email, "@")+1:])
			if slices.Contains(c.Domains, dom) {
				hash, err := auth.HashPassword(auth.RandomID(32))
				if err != nil {
					return nil, "", "couldn't create your account; try again", err
				}
				id := auth.RandomID(9)
				if _, err := a.Store.Apply(store.NewCommand(store.OpUserCreate, "single sign-on", store.UserCreate{
					ID: id, Username: strings.ToLower(cl.Email), Role: store.RoleViewer, PasswordHash: hash})); err != nil {
					return nil, "", "couldn't create your account: " + err.Error(), err
				}
				u, byEmail = a.Store.State().Users[id], true
			}
		}
		if u == nil {
			return nil, "", notAllowed, nil
		}
		if u.Disabled {
			return nil, "", "this account is turned off", nil
		}
		if !byEmail {
			if !u.MFAEnrolled() {
				return nil, "", "sign in with your DNServ password once to set up two-factor sign-in, then " + c.Name + " will work", nil
			}
			return u, subject, "", nil
		}
		if _, err := a.Store.Apply(store.NewCommand(store.OpUserSSOLink, u.Username, store.UserSSOLink{ID: u.ID, Subject: subject})); err != nil {
			if errors.Is(err, store.ErrUnavailable) {
				return nil, "", "the first single sign-on needs the cluster; sign in with your password for now", err
			}
			return nil, "", notAllowed, err
		}
	}
	if u.Disabled {
		return nil, "", "this account is turned off", nil
	}
	return u, "", "", nil
}

// ssoTrusted reports whether a full session without DNServ's own second
// factor is allowed: it came through single sign-on and the provider is
// still trusted for MFA. Turning that off ends such sessions.
func ssoTrusted(st *store.State, s *auth.Session) bool {
	return s.Via == "sso" && st.SSO != nil && st.SSO.TrustMFA
}

// sameSSOIssuer compares issuer addresses as Clean stores them.
func sameSSOIssuer(a, b string) bool {
	norm := func(s string) string { return strings.TrimRight(strings.TrimSpace(s), "/") }
	return norm(a) == norm(b)
}

func oneLine(s string) string { return strings.NewReplacer("\n", " ", "\r", " ").Replace(s) }

func sameIssuer(a, b string) bool {
	ia, _, _ := strings.Cut(a, " ")
	ib, _, _ := strings.Cut(b, " ")
	return ia == ib
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// ssoView is the config as the API shows it: never the secret.
type ssoView struct {
	Enabled     bool     `json:"enabled"`
	Name        string   `json:"name"`
	Issuer      string   `json:"issuer"`
	ClientID    string   `json:"client_id"`
	HasSecret   bool     `json:"has_secret"`
	RedirectURL string   `json:"redirect_url"`
	AutoCreate  bool     `json:"auto_create"`
	Domains     []string `json:"domains"`
	TrustMFA    bool     `json:"trust_mfa"`
	Linked      int      `json:"linked_users"`
}

func (a *API) getSSO(w http.ResponseWriter, _ *http.Request, _ *Principal) {
	st := a.Store.State()
	v := ssoView{Domains: []string{}}
	if c := st.SSO; c != nil {
		v = ssoView{Enabled: true, Name: c.Name, Issuer: c.Issuer, ClientID: c.ClientID, HasSecret: c.ClientSecret != "",
			RedirectURL: c.RedirectURL, AutoCreate: c.AutoCreate, Domains: append([]string{}, c.Domains...), TrustMFA: c.TrustMFA}
		for _, u := range st.Users {
			if strings.HasPrefix(u.SSOSubject, c.Issuer+" ") {
				v.Linked++
			}
		}
	}
	writeJSON(w, http.StatusOK, v)
}

// ssoInput is a PUT or test body. A nil secret keeps the saved one; ""
// removes it (for providers that use PKCE without a secret).
type ssoInput struct {
	Name         string   `json:"name"`
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"client_id"`
	ClientSecret *string  `json:"client_secret"`
	RedirectURL  string   `json:"redirect_url"`
	AutoCreate   bool     `json:"auto_create"`
	Domains      []string `json:"domains"`
	TrustMFA     bool     `json:"trust_mfa"`
}

func (a *API) ssoFromInput(in ssoInput) store.SSOConfig {
	c := store.SSOConfig{Name: in.Name, Issuer: in.Issuer, ClientID: in.ClientID, RedirectURL: in.RedirectURL,
		AutoCreate: in.AutoCreate, Domains: in.Domains, TrustMFA: in.TrustMFA}
	if in.ClientSecret != nil {
		c.ClientSecret = *in.ClientSecret
	} else if old := a.Store.State().SSO; old != nil && sameSSOIssuer(old.Issuer, in.Issuer) {
		// The saved secret only goes back to the provider it was made
		// for: a new issuer needs it typed again.
		c.ClientSecret = old.ClientSecret
	}
	return c
}

func (a *API) putSSO(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !personOnly(w, p, "set up single sign-on") {
		return
	}
	var in ssoInput
	if !readJSON(w, r, &in) {
		return
	}
	c := a.ssoFromInput(in)
	if strings.TrimSpace(c.Issuer) == "" {
		writeErr(w, http.StatusBadRequest, "an issuer address is required")
		return
	}
	if err := c.Clean(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpSSOSet, p.Actor(), c)); !ok {
		return
	}
	a.getSSO(w, r, p)
}

func (a *API) deleteSSO(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !personOnly(w, p, "change single sign-on") {
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpSSOSet, p.Actor(), store.SSOConfig{})); !ok {
		return
	}
	a.getSSO(w, r, p)
}

// testSSO reads the provider's discovery document, so a typo in the
// issuer shows before anyone tries to sign in.
func (a *API) testSSO(w http.ResponseWriter, r *http.Request, _ *Principal) {
	var in ssoInput
	if !readJSON(w, r, &in) {
		return
	}
	c := a.ssoFromInput(in)
	if err := c.Clean(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, ssoHTTP), c.Issuer)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	var meta struct {
		Methods []string `json:"token_endpoint_auth_methods_supported"`
		PKCE    []string `json:"code_challenge_methods_supported"`
	}
	_ = p.Claims(&meta)
	out := map[string]any{"ok": true, "authorization_endpoint": p.Endpoint().AuthURL}
	if len(meta.PKCE) > 0 && !slices.Contains(meta.PKCE, "S256") {
		out["warning"] = "this provider doesn't list PKCE (S256) support; sign-in may still work"
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *API) unlinkSSO(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !personOnly(w, p, "change single sign-on") {
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpUserSSOLink, p.Actor(), store.UserSSOLink{ID: r.PathValue("id")})); !ok {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
