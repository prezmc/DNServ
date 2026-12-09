package api

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/prezmc/dnserv/internal/qexport"
	"github.com/prezmc/dnserv/internal/store"
)

// Exporter sends queries to syslog or HTTP (see internal/qexport).
type Exporter interface {
	Stats() qexport.Stats
	Test(*store.QueryExport) error
}

func (a *API) exportRoutes(m *http.ServeMux) {
	// Every query, with who asked, leaves the network: admins only, like
	// how long history is kept.
	m.HandleFunc("GET /api/v1/export", a.authed(store.PermUsers, a.exportGet))
	m.HandleFunc("PUT /api/v1/export", a.authed(store.PermUsers, a.exportSet))
	m.HandleFunc("POST /api/v1/export/test", a.authed(store.PermUsers, a.exportTest))
}

// exportView is the export target as the API shows it: never the token.
type exportView struct {
	Syslog      string         `json:"syslog"`
	SyslogProto string         `json:"syslog_proto"`
	URL         string         `json:"url"`
	Header      string         `json:"header"`
	Only        string         `json:"only"`
	TokenSet    bool           `json:"token_set"`
	Stats       *qexport.Stats `json:"stats,omitempty"`
}

func (a *API) exportGet(w http.ResponseWriter, r *http.Request, p *Principal) {
	v := exportView{SyslogProto: "udp"}
	if c := a.Store.State().QueryExport; c != nil {
		v = exportView{Syslog: c.Syslog, SyslogProto: c.SyslogProto, URL: c.URL, Header: c.Header, Only: c.Only, TokenSet: c.Token != ""}
		if v.SyslogProto == "" {
			v.SyslogProto = "udp"
		}
	}
	if a.Export != nil {
		s := a.Export.Stats()
		v.Stats = &s
	}
	writeJSON(w, http.StatusOK, v)
}

// exportIn is what PUT and test take. Token nil keeps the saved one; ""
// removes it.
type exportIn struct {
	Syslog      string  `json:"syslog"`
	SyslogProto string  `json:"syslog_proto"`
	URL         string  `json:"url"`
	Header      string  `json:"header"`
	Token       *string `json:"token"`
	Only        string  `json:"only"`
}

func (a *API) exportTarget(w http.ResponseWriter, r *http.Request) (*store.QueryExport, bool) {
	var in exportIn
	if !readJSON(w, r, &in) {
		return nil, false
	}
	c := &store.QueryExport{Syslog: in.Syslog, SyslogProto: in.SyslogProto, URL: in.URL, Header: in.Header, Only: in.Only}
	if in.Token != nil {
		c.Token = *in.Token
	} else if old := a.Store.State().QueryExport; old != nil && sameWebHost(old.URL, in.URL) {
		// The saved token only goes to the server it was made for: a
		// new address needs it typed again.
		c.Token = old.Token
	}
	if err := c.Clean(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return nil, false
	}
	return c, true
}

func (a *API) exportSet(w http.ResponseWriter, r *http.Request, p *Principal) {
	c, ok := a.exportTarget(w, r)
	if !ok {
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpQueryExport, p.Actor(), c)); !ok {
		return
	}
	a.exportGet(w, r, p)
}

// exportTest sends one made-up query to the targets given (not saved).
func (a *API) exportTest(w http.ResponseWriter, r *http.Request, p *Principal) {
	c, ok := a.exportTarget(w, r)
	if !ok {
		return
	}
	if !c.On() {
		writeErr(w, http.StatusBadRequest, "enter a syslog server or a web address first")
		return
	}
	if a.Export == nil {
		writeErr(w, http.StatusServiceUnavailable, "query export isn't running on this server")
		return
	}
	if err := a.Export.Test(c); err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// sameWebHost reports whether two web addresses go to the same scheme,
// host and port.
func sameWebHost(a, b string) bool {
	ua, err1 := url.Parse(strings.TrimSpace(a))
	ub, err2 := url.Parse(strings.TrimSpace(b))
	return err1 == nil && err2 == nil && ua.Host != "" &&
		strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}
