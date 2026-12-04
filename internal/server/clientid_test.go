package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"

	"github.com/prezmc/dnserv/internal/policy"
	"github.com/prezmc/dnserv/internal/querylog"
	"github.com/prezmc/dnserv/internal/store"
)

func TestIDFromPath(t *testing.T) {
	for path, want := range map[string]string{
		"/dns-query":            "",
		"/dns-query/kids-ipad":  "kids-ipad",
		"/dns-query/Kids-iPad/": "kids-ipad",
		"/dns-query/bad_id":     "!",
		"/dns-query/a/b":        "!",
		"/other/kids":           "!",
	} {
		id, ok := idFromPath("/dns-query", path)
		if want == "!" {
			if ok {
				t.Errorf("%s: want refused, got %q", path, id)
			}
			continue
		}
		if path != "/dns-query" && (!ok || id != want) {
			t.Errorf("%s: got %q %v, want %q", path, id, ok, want)
		}
	}
}

// A device with an encrypted-DNS ID gets its group's filtering from any
// address, over DNS over HTTPS (path) and DNS over TLS (name).
func TestClientIDPolicy(t *testing.T) {
	up := &fakeResolver{}
	s, _ := startEncrypted(t, up)
	st := &store.State{
		Groups:  map[string]*store.Group{"kids": {ID: "kids", Name: "Kids", Rules: []string{"||games.example^"}}},
		Devices: map[string]*store.Device{"ipad": {ID: "ipad", Name: "iPad", ClientIDs: []string{"kids-ipad"}, Group: "kids"}},
	}
	s.SetPolicy(policy.Build(st))
	ql := querylog.New(100)
	s.SetQueryLog(ql)

	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	doh := func(path string) (*dns.Msg, int) {
		q := new(dns.Msg)
		q.SetQuestion("games.example.", dns.TypeA)
		raw, _ := q.Pack()
		resp, err := client.Post("https://"+s.DoHAddrs()[0]+path, "application/dns-message", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		m := new(dns.Msg)
		if resp.StatusCode == 200 {
			if err := m.Unpack(body); err != nil {
				t.Fatal(err)
			}
		}
		return m, resp.StatusCode
	}
	if m, _ := doh("/dns-query"); isBlocked(m) {
		t.Fatal("without the ID, the group shouldn't apply")
	}
	if m, _ := doh("/dns-query/kids-ipad"); !isBlocked(m) {
		t.Fatalf("with the ID, the Kids group should apply: %v", m)
	}
	if _, code := doh("/dns-query/bad_id!"); code != http.StatusNotFound {
		t.Fatalf("a bad ID path should be 404, got %d", code)
	}
	if e := ql.Query(querylog.Filter{ClientIDs: []string{"kids-ipad"}}); len(e) != 1 || e[0].ClientID != "kids-ipad" {
		t.Fatalf("query log by ID: %+v", e)
	}

	// DNS over TLS: the ID is the first label of the name asked for.
	_, dotAddrs := s.Addrs()
	var dot string
	for _, a := range dotAddrs {
		dot = a // the last TCP listener is DoT
	}
	ask := func(sni string) *dns.Msg {
		c := &dns.Client{Net: "tcp-tls", Timeout: 3 * time.Second, TLSConfig: &tls.Config{InsecureSkipVerify: true, ServerName: sni}}
		q := new(dns.Msg)
		q.SetQuestion("games.example.", dns.TypeA)
		r, _, err := c.Exchange(q, dot)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := ask("kids-ipad.dns.example"); !isBlocked(r) {
		t.Fatalf("DoT with the ID in the name should apply the group: %v", r)
	}
	if r := ask("dns.example"); isBlocked(r) {
		t.Fatalf("DoT without an ID: %v", r)
	}
	if r := ask("other.dns.example"); isBlocked(r) {
		t.Fatalf("an unknown first label isn't an ID: %v", r)
	}

	// DNS over QUIC: the same, from the name the connection was made to.
	qaddrs := s.QUICAddrs()
	if len(qaddrs) == 0 {
		t.Fatal("no DoQ listener")
	}
	doq := func(sni string) *dns.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		c, err := quic.DialAddr(ctx, qaddrs[0], &tls.Config{InsecureSkipVerify: true, ServerName: sni, NextProtos: []string{"doq"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		m, err := doqAsk(t, c, "games.example", 0)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if r := doq("kids-ipad.dns.example"); !isBlocked(r) {
		t.Fatalf("DoQ with the ID in the name should apply the group: %v", r)
	}
	if r := doq("dns.example"); isBlocked(r) {
		t.Fatalf("DoQ without an ID: %v", r)
	}
}
