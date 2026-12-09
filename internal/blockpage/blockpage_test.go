package blockpage

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/prezmc/dnserv/internal/filter"
)

func TestPage(t *testing.T) {
	var asked string
	var from netip.Addr
	p := New(func(name string, client netip.Addr) (filter.Match, string) {
		asked, from = name, client
		if name == "ads.example.com" {
			return filter.Match{Blocked: true, Source: "Blocked service: TikTok"}, "Kids"
		}
		return filter.Match{}, ""
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.SetNote("Ask Sam <sam@example.com>")

	get := func(method, host string) (*httptest.ResponseRecorder, string) {
		r := httptest.NewRequest(method, "http://"+host+"/some/path?x=1", nil)
		r.RemoteAddr = "192.168.1.20:5555"
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w, w.Body.String()
	}
	w, body := get("GET", "ADS.example.com.:80")
	if w.Code != http.StatusForbidden || asked != "ads.example.com" || from != netip.MustParseAddr("192.168.1.20") {
		t.Fatalf("code %d, asked %q from %v", w.Code, asked, from)
	}
	for _, want := range []string{"ads.example.com", "TikTok is blocked here", "Device group: Kids", "Ask Sam &lt;sam@example.com&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q:\n%s", want, body)
		}
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers: %v", w.Header())
	}
	// A Host with markup is escaped.
	_, body = get("GET", `x"><script>.example`)
	if strings.Contains(body, "<script>") {
		t.Fatal("host not escaped")
	}
	// Opened by address: a short note, not a block.
	w, body = get("GET", "192.168.1.2")
	if w.Code != http.StatusOK || !strings.Contains(body, "port 8080") {
		t.Fatalf("self page: %d %s", w.Code, body)
	}
	if w, _ := get("POST", "ads.example.com"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", w.Code)
	}
	if w, body := get("HEAD", "ads.example.com"); w.Code != http.StatusForbidden || body != "" {
		t.Fatalf("HEAD: %d %q", w.Code, body)
	}
}

func TestStartStop(t *testing.T) {
	p := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := p.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	addr := p.Running()
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// Asked again for the same address: keeps the running one.
	if err := p.Start("127.0.0.1:0"); err != nil || p.Running() != addr {
		t.Fatal("restarted", err)
	}
	p.Stop()
	if p.Running() != "" {
		t.Fatal("still running")
	}
	if _, err := http.Get("http://" + addr + "/"); err == nil {
		t.Fatal("still answering")
	}
}

func TestAllowedClientsOnly(t *testing.T) {
	p := New(func(string, netip.Addr) (filter.Match, string) {
		return filter.Match{Blocked: true, Source: "Secret list"}, "Kids"
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.Allowed = func(a netip.Addr) bool { return a.IsPrivate() }
	get := func(from string) (int, string) {
		r := httptest.NewRequest("GET", "http://ads.example.com/", nil)
		r.RemoteAddr = from
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, body := get("203.0.113.5:4000"); code != http.StatusForbidden || strings.Contains(body, "Secret list") {
		t.Fatalf("outside client: %d %s", code, body)
	}
	if code, body := get("192.168.1.20:4000"); code != http.StatusForbidden || !strings.Contains(body, "Secret list") {
		t.Fatalf("inside client: %d %s", code, body)
	}
}
