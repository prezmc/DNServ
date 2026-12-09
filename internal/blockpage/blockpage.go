// Package blockpage serves the page a browser sees when it opens a
// blocked site in "page" block mode: blocked names resolve to a DNServ
// node, which answers every plain-HTTP request with an explanation.
//
// Sites opened over HTTPS can't be shown this page: the browser expects
// the site's own certificate and shows its own warning instead. Most
// sites are HTTPS, so the page mostly helps with typed-in addresses,
// plain-HTTP links and apps that use HTTP.
package blockpage

import (
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prezmc/dnserv/internal/filter"
)

// Explainer says why a name is blocked for a client, and the device
// group that applied ("" for none).
type Explainer func(name string, client netip.Addr) (filter.Match, string)

// Page is the block page server. Its zero value isn't usable; use New.
type Page struct {
	// Allowed, when set, says which clients may see the page: those that
	// may use the DNS server. Others get a bare refusal, so the page
	// can't be used from outside to learn what is blocked here.
	Allowed func(netip.Addr) bool

	explain Explainer
	note    atomic.Pointer[string]
	log     *slog.Logger

	mu   sync.Mutex
	srv  *http.Server
	want string // the address asked for, like ":80"
	addr string // where it listens
}

// New returns a page that explains blocks with explain.
func New(explain Explainer, log *slog.Logger) *Page {
	p := &Page{explain: explain, log: log}
	p.SetNote("")
	return p
}

// SetNote sets the owner's note shown on the page.
func (p *Page) SetNote(n string) { p.note.Store(&n) }

// Running reports the address being served ("" when stopped).
func (p *Page) Running() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.srv == nil {
		return ""
	}
	return p.addr
}

// Start serves on addr, or does nothing if it already is.
func (p *Page) Start(addr string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.srv != nil && p.want == addr {
		return nil
	}
	if p.srv != nil {
		p.stopLocked()
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	p.srv, p.want, p.addr = srv, addr, ln.Addr().String()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.log.Warn("block page stopped", "err", err)
		}
	}()
	p.log.Info("block page serving", "addr", p.addr)
	return nil
}

// Stop stops serving.
func (p *Page) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopLocked()
}

func (p *Page) stopLocked() {
	if p.srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = p.srv.Shutdown(ctx)
	p.srv = nil
	p.want, p.addr = "", ""
}

type view struct {
	Host, Reason, Group, Note string
	Self                      bool
}

var page = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{if .Self}}DNServ{{else}}Blocked: {{.Host}}{{end}}</title>
<style>
:root{color-scheme:light dark}
body{font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;display:grid;place-items:center;min-height:100vh;background:#f4f5f7;color:#1d2330}
main{max-width:34rem;margin:1rem;padding:2rem;background:#fff;border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,.12)}
h1{font-size:1.35rem;margin:0 0 .75rem}
.host{font-weight:600;word-break:break-all}
.muted{color:#5b6475;font-size:.9rem}
.note{border-left:3px solid #4f6bed;padding:.25rem .75rem;margin:1rem 0;white-space:pre-line}
@media (prefers-color-scheme:dark){body{background:#14171d;color:#e6e8ee}main{background:#1d2129;box-shadow:none}.muted{color:#9aa3b5}}
</style></head><body><main>
{{if .Self}}<h1>DNServ</h1>
<p>This address shows a page when someone opens a blocked site. The dashboard is on port 8080.</p>
{{else}}<h1>This site is blocked on this network</h1>
<p><span class="host">{{.Host}}</span> was blocked by DNServ{{if .Reason}} ({{.Reason}}){{end}}.</p>
{{if .Group}}<p class="muted">Device group: {{.Group}}</p>{{end}}
{{if .Note}}<p class="note">{{.Note}}</p>{{end}}
<p class="muted">If you think this is a mistake, ask whoever looks after this network to allow it.</p>
{{end}}</main></body></html>
`))

// ServeHTTP answers every request with the page for the Host it asked for.
func (p *Page) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "blocked", http.StatusMethodNotAllowed)
		return
	}
	if p.Allowed != nil {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !p.Allowed(ap.Addr().Unmap()) {
			http.Error(w, "not available", http.StatusForbidden)
			return
		}
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]."))
	v := view{Host: host, Note: *p.note.Load()}
	if _, err := netip.ParseAddr(host); err == nil || host == "" || len(host) > 253 {
		// Opened by address, not as a blocked site.
		v.Self = true
	} else if client, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && p.explain != nil {
		m, group := p.explain(host, client.Addr().Unmap())
		v.Group = group
		if m.Blocked {
			v.Reason = reason(m)
		}
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	status := http.StatusForbidden
	if v.Self {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_ = page.Execute(w, v)
}

// reason puts a match's source in words for the page.
func reason(m filter.Match) string {
	src := m.Source
	switch {
	case src == "":
		return ""
	case src == "Custom rules":
		return "a rule on this network"
	case src == "Bypass protection":
		return "it could be used to get around this network's filtering"
	case strings.HasPrefix(src, "Blocked service: "):
		return strings.TrimPrefix(src, "Blocked service: ") + " is blocked here"
	case strings.HasPrefix(src, "Group "):
		return "a rule for " + strings.TrimPrefix(src, "Group ")
	case strings.HasPrefix(src, "Schedule "):
		return "the " + strings.TrimPrefix(src, "Schedule ") + " schedule"
	}
	return "it is on the blocklist " + src
}
