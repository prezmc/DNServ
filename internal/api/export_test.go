package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prezmc/dnserv/internal/qexport"
	"github.com/prezmc/dnserv/internal/store"
)

type fakeExporter struct{ tested *store.QueryExport }

func (f *fakeExporter) Stats() qexport.Stats { return qexport.Stats{Sent: 7} }
func (f *fakeExporter) Test(c *store.QueryExport) error {
	f.tested = c
	return nil
}

func TestQueryExport(t *testing.T) {
	e := newEnv(t)
	fx := &fakeExporter{}
	e.api.Export = fx
	admin, _ := e.setupAdmin()

	var v exportView
	admin.want(200, "GET", "/api/v1/export", nil, &v)
	if v.Syslog != "" || v.URL != "" || v.Stats == nil || v.Stats.Sent != 7 {
		t.Fatalf("empty: %+v", v)
	}
	admin.want(400, "PUT", "/api/v1/export", map[string]any{"url": "ftp://x"}, nil)
	admin.want(400, "PUT", "/api/v1/export", map[string]any{"syslog": "a b"}, nil)
	admin.want(200, "PUT", "/api/v1/export", map[string]any{"syslog": "192.168.1.30", "url": "https://logs.example/in", "token": "Bearer abc"}, &v)
	if v.Syslog != "192.168.1.30:514" || v.SyslogProto != "udp" || !v.TokenSet {
		t.Fatalf("saved: %+v", v)
	}
	// The token is never returned, and kept when not sent.
	var rawView map[string]any
	admin.want(200, "GET", "/api/v1/export", nil, &rawView)
	if b, _ := json.Marshal(rawView); strings.Contains(string(b), "Bearer abc") {
		t.Fatal("token leaked")
	}
	admin.want(200, "PUT", "/api/v1/export", map[string]any{"url": "https://logs.example/in", "only": "blocked"}, &v)
	if c := e.api.Store.State().QueryExport; c == nil || c.Token != "Bearer abc" || c.Syslog != "" || c.Only != "blocked" {
		t.Fatalf("state: %+v", c)
	}
	// Test uses the saved token too.
	admin.want(200, "POST", "/api/v1/export/test", map[string]any{"url": "https://logs.example/in"}, nil)
	if fx.tested == nil || fx.tested.Token != "Bearer abc" {
		t.Fatalf("tested: %+v", fx.tested)
	}
	// "" removes the token; nothing to send to turns it off.
	admin.want(200, "PUT", "/api/v1/export", map[string]any{"url": "https://logs.example/in", "token": ""}, &v)
	if v.TokenSet {
		t.Fatal("token should be removed")
	}
	admin.want(200, "PUT", "/api/v1/export", map[string]any{}, nil)
	if e.api.Store.State().QueryExport != nil {
		t.Fatal("export should be off")
	}
	// Admins only.
	admin.want(201, "POST", "/api/v1/users", map[string]any{"username": "pat", "password": pw, "role": "power", "perms": []string{store.PermNetwork, store.PermQueryLog}}, nil)
	c := e.client()
	c.want(200, "POST", "/api/v1/auth/login", map[string]string{"username": "pat", "password": pw}, nil)
	var begin struct{ Secret string }
	c.want(200, "POST", "/api/v1/auth/totp/begin", map[string]string{}, &begin)
	c.want(200, "POST", "/api/v1/auth/totp/confirm", map[string]string{"code": e.code(begin.Secret)}, nil)
	c.want(403, "GET", "/api/v1/export", nil, nil)
	c.want(403, "PUT", "/api/v1/export", map[string]any{"url": "https://x.example"}, nil)
}
