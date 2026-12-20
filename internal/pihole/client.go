package pihole

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/prezmc/dnserv/internal/adguard"
)

// Conn says how to reach Pi-hole.
type Conn struct {
	URL string
	// Password is the web password or an app password.
	Password string
	// TOTP is the two-factor code, when Pi-hole asks for one.
	TOTP string
	// Insecure accepts a self-signed HTTPS certificate (Pi-hole makes
	// one by default).
	Insecure bool
}

var (
	// ErrAuth means Pi-hole refused the password.
	ErrAuth = errors.New("Pi-hole didn't accept that password")
	// ErrNeedCode means Pi-hole has two-factor sign-in turned on.
	ErrNeedCode = errors.New("Pi-hole asks for a two-factor code: enter the code from your authenticator app, or use an app password (Pi-hole: Settings → Web interface / API → Configure app password)")
)

const maxBody = 32 << 20

// NormalizeURL turns "192.168.1.2" or "http://pi.hole/admin/" into a base
// address such as "http://192.168.1.2".
func NormalizeURL(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("enter Pi-hole's address, like http://192.168.1.2")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("%q isn't a web address like http://192.168.1.2", s)
	}
	if u.User != nil {
		return "", errors.New("put the password in its own box, not in the address")
	}
	u.RawQuery, u.Fragment = "", ""
	p := strings.TrimSuffix(u.Path, "/")
	for _, suffix := range []string{"/admin", "/api"} {
		p = strings.TrimSuffix(p, suffix)
	}
	u.Path = p
	return u.String(), nil
}

// Fetch reads everything DNServ can import from Pi-hole 6. It signs in,
// reads, and signs out again so the session doesn't hold one of Pi-hole's
// few API seats.
func Fetch(ctx context.Context, c Conn) (*adguard.Snapshot, error) {
	r, err := FetchRaw(ctx, c)
	if err != nil {
		return nil, err
	}
	return Convert(r), nil
}

// FetchRaw reads Pi-hole's answers without converting them.
func FetchRaw(ctx context.Context, c Conn) (*Raw, error) {
	base, err := NormalizeURL(c.URL)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil // Pi-hole is on the local network
	if c.Insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	f := &fetcher{ctx: ctx, base: base, hc: &http.Client{
		Transport:     tr,
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if err := f.signIn(c); err != nil {
		return nil, err
	}
	defer f.signOut()

	r := &Raw{Source: base}
	opt := func(name, path string, v any) {
		if err := f.call(http.MethodGet, path, nil, v); err != nil {
			r.Missing = append(r.Missing, name)
		}
	}
	var ver struct {
		Version struct {
			Core struct {
				Local struct {
					Version string `json:"version"`
				} `json:"local"`
			} `json:"core"`
			FTL struct {
				Local struct {
					Version string `json:"version"`
				} `json:"local"`
			} `json:"ftl"`
		} `json:"version"`
	}
	opt("version", "/api/info/version", &ver)
	r.Version = ver.Version.Core.Local.Version
	if r.Version == "" {
		r.Version = ver.Version.FTL.Local.Version
	}
	r.Missing = nil // the version is only for show

	var lists struct {
		Lists []List `json:"lists"`
	}
	var domains struct {
		Domains []Domain `json:"domains"`
	}
	var groups struct {
		Groups []Group `json:"groups"`
	}
	var clients struct {
		Clients []Client `json:"clients"`
	}
	var cfg struct {
		Config Config `json:"config"`
	}
	opt("lists", "/api/lists", &lists)
	opt("allowed and blocked domains", "/api/domains", &domains)
	opt("groups", "/api/groups", &groups)
	opt("clients", "/api/clients", &clients)
	opt("DNS and DHCP settings", "/api/config", &cfg)
	if len(r.Missing) == 5 {
		return nil, fmt.Errorf("Pi-hole at %s answered the sign-in but none of its settings; check the password has full access (an app password works)", base)
	}
	r.Lists, r.Domains, r.Groups, r.Clients, r.Config = lists.Lists, domains.Domains, groups.Groups, clients.Clients, cfg.Config
	return r, nil
}

type fetcher struct {
	ctx  context.Context
	hc   *http.Client
	base string
	sid  string
}

type session struct {
	Session struct {
		Valid   bool   `json:"valid"`
		TOTP    bool   `json:"totp"`
		SID     string `json:"sid"`
		Message string `json:"message"`
	} `json:"session"`
	Error struct {
		Key     string `json:"key"`
		Message string `json:"message"`
	} `json:"error"`
}

func (f *fetcher) signIn(c Conn) error {
	// No password set: Pi-hole answers GET /api/auth with a valid session.
	var s session
	err := f.call(http.MethodGet, "/api/auth", nil, &s)
	var he *httpError
	switch {
	case err == nil && s.Session.Valid:
		return nil
	case err == nil, errors.As(err, &he) && he.code == http.StatusUnauthorized:
	case errors.As(err, &he) && he.code == http.StatusNotFound:
		return fmt.Errorf("%s doesn't look like Pi-hole 6 (no /api/auth). Pi-hole 5 has no API for its lists: update to Pi-hole 6 first, which keeps your settings", f.base)
	default:
		return err
	}
	if c.Password == "" {
		return errors.New("enter Pi-hole's password (or an app password)")
	}
	body := map[string]any{"password": c.Password}
	if code := strings.ReplaceAll(strings.TrimSpace(c.TOTP), " ", ""); code != "" {
		n, err := strconv.Atoi(code)
		if err != nil || len(code) != 6 {
			return errors.New("the two-factor code is 6 digits")
		}
		body["totp"] = n
	}
	s, he = session{}, nil
	err = f.call(http.MethodPost, "/api/auth", body, &s)
	switch {
	case err == nil && s.Session.Valid:
		f.sid = s.Session.SID
		return nil
	case errors.As(err, &he) && he.code == http.StatusTooManyRequests:
		return errors.New("Pi-hole is refusing sign-ins for now (too many attempts, or every API session is in use). Wait a minute, or sign out of Pi-hole in other browsers, then try again")
	case errors.As(err, &he) && he.code == http.StatusBadRequest && body["totp"] == nil:
		return ErrNeedCode
	case err == nil, errors.As(err, &he) && he.code == http.StatusUnauthorized:
		if he != nil && he.session.Error.Key != "" && body["totp"] != nil {
			return errors.New("Pi-hole didn't accept that two-factor code (each code works once; wait for the next one)")
		}
		return ErrAuth
	}
	return err
}

func (f *fetcher) signOut() {
	if f.sid == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, f.base+"/api/auth", nil)
	if err != nil {
		return
	}
	req.Header.Set("X-FTL-SID", f.sid)
	if resp, err := f.hc.Do(req); err == nil {
		resp.Body.Close()
	}
}

type httpError struct {
	code    int
	path    string
	session session
}

func (e *httpError) Error() string {
	return fmt.Sprintf("Pi-hole answered %d %s for %s", e.code, http.StatusText(e.code), e.path)
}

func (f *fetcher) call(method, path string, body, v any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(f.ctx, method, f.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if f.sid != "" {
		req.Header.Set("X-FTL-SID", f.sid)
	}
	resp, err := f.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && ue.Timeout() {
			return fmt.Errorf("Pi-hole at %s didn't answer in time", f.base)
		}
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("couldn't reach Pi-hole at %s: %v", f.base, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if loc := resp.Header.Get("Location"); loc != "" {
			return fmt.Errorf("Pi-hole sent DNServ on to %s: use that address instead", loc)
		}
		return fmt.Errorf("Pi-hole answered %s for %s", resp.Status, path)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	if len(b) > maxBody {
		return fmt.Errorf("Pi-hole's answer for %s is too large", path)
	}
	if resp.StatusCode != http.StatusOK {
		he := &httpError{code: resp.StatusCode, path: path}
		_ = json.Unmarshal(b, &he.session)
		return he
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s doesn't look like Pi-hole 6 (%s isn't JSON)", f.base, path)
	}
	return nil
}
