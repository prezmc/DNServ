package store

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Single sign-on ops.
const (
	OpSSOSet      = "sso.set"       // SSOConfig (empty Issuer: off)
	OpUserSSOLink = "user.sso_link" // UserSSOLink
)

// SSOConfig lets people sign in with an OpenID Connect provider (Google,
// Microsoft Entra ID, Authentik, Keycloak, Okta and the like). It holds
// the client secret, so like the backup targets it is kept out of
// settings and their history, and the API never returns the secret.
type SSOConfig struct {
	// Name is shown on the button: "Sign in with <Name>".
	Name string `json:"name"`
	// Issuer is the provider's issuer URL; its
	// /.well-known/openid-configuration is read from there.
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	// RedirectURL is this dashboard's callback address, registered with
	// the provider.
	RedirectURL string `json:"redirect_url"`
	// AutoCreate adds a viewer account the first time someone from one
	// of Domains signs in. Off: only existing users can use it.
	AutoCreate bool     `json:"auto_create,omitempty"`
	Domains    []string `json:"domains,omitempty"`
	// TrustMFA skips DNServ's own second step after a provider sign-in,
	// for providers that already require MFA. Off: the authenticator
	// code (or a passkey) is still asked for.
	TrustMFA bool `json:"trust_mfa,omitempty"`
}

// UserSSOLink ties a user to a provider account (Subject "": untie).
type UserSSOLink struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
}

// SSOSubject is how a provider account is stored on a user: the issuer
// and the provider's stable subject id.
func SSOSubject(issuer, sub string) string { return strings.TrimRight(issuer, "/") + " " + sub }

// Clean trims and checks the config.
func (c *SSOConfig) Clean() error {
	c.Name, c.Issuer, c.ClientID = strings.TrimSpace(c.Name), strings.TrimRight(strings.TrimSpace(c.Issuer), "/"), strings.TrimSpace(c.ClientID)
	c.ClientSecret, c.RedirectURL = strings.TrimSpace(c.ClientSecret), strings.TrimSpace(c.RedirectURL)
	if c.Name == "" {
		c.Name = "single sign-on"
	}
	if len(c.Name) > 40 {
		return errors.New("the button name can be at most 40 characters")
	}
	u, err := url.Parse(c.Issuer)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
		return fmt.Errorf("%q isn't an issuer address (https://…)", c.Issuer)
	}
	if c.ClientID == "" || len(c.ClientID) > 512 || len(c.ClientSecret) > 4096 {
		return errors.New("a client ID is required")
	}
	r, err := url.Parse(c.RedirectURL)
	if err != nil || r.Host == "" || (r.Scheme != "https" && r.Scheme != "http") || r.Path != "/api/v1/auth/sso/callback" {
		return fmt.Errorf("%q isn't this dashboard's callback address", c.RedirectURL)
	}
	var doms []string
	for _, d := range c.Domains {
		d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if d == "" {
			continue
		}
		if strings.ContainsAny(d, " @/") || !strings.Contains(d, ".") {
			return fmt.Errorf("%q isn't an email domain like example.com", d)
		}
		doms = append(doms, d)
	}
	c.Domains = doms
	if c.AutoCreate && len(c.Domains) == 0 {
		return errors.New("new accounts need at least one email domain they may come from")
	}
	if len(c.Domains) > 20 {
		return errors.New("at most 20 email domains")
	}
	return nil
}

func isLoopbackHost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// UserBySSO finds the user tied to a provider account.
func (st *State) UserBySSO(subject string) *User {
	if subject == "" {
		return nil
	}
	for _, u := range st.Users {
		if u.SSOSubject == subject {
			return u
		}
	}
	return nil
}

func applySSO(st *State, c Command, dec func(any) error) (any, *AuditEntry, error) {
	switch c.Op {
	case OpSSOSet:
		var d SSOConfig
		if err := dec(&d); err != nil {
			return nil, nil, err
		}
		if strings.TrimSpace(d.Issuer) == "" {
			st.SSO = nil
			return nil, audit("turned off single sign-on", nil, nil), nil
		}
		if err := d.Clean(); err != nil {
			return nil, nil, err
		}
		st.SSO = &d
		// The audit log gets the provider, never the secret.
		return nil, audit("set up single sign-on with "+d.Name, nil, map[string]any{
			"issuer": d.Issuer, "client_id": d.ClientID, "secret": d.ClientSecret != "", "redirect_url": d.RedirectURL,
			"auto_create": d.AutoCreate, "domains": d.Domains, "trust_mfa": d.TrustMFA}), nil

	case OpUserSSOLink:
		var d UserSSOLink
		if err := dec(&d); err != nil {
			return nil, nil, err
		}
		u, ok := st.Users[d.ID]
		if !ok {
			return nil, nil, ErrNotFound
		}
		if d.Subject == "" {
			if u.SSOSubject == "" {
				return nil, nil, nil
			}
			u.SSOSubject = ""
			return nil, audit(fmt.Sprintf("unlinked single sign-on for %q", u.Username), nil, nil), nil
		}
		if o := st.UserBySSO(d.Subject); o != nil && o.ID != u.ID {
			return nil, nil, errors.New("that provider account is already linked to another user")
		}
		u.SSOSubject = d.Subject
		return nil, audit(fmt.Sprintf("linked single sign-on for %q", u.Username), nil, nil), nil
	}
	return nil, nil, fmt.Errorf("unknown op %q", c.Op)
}
