package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/prezmc/dnserv/internal/config"
)

// TestBuildResolverDNSSEC wires forward mode with DNSSEC checks to a fake
// upstream that has no signatures. With the root trust anchor, Unbound
// asks the upstream for the root keys and refuses the unsigned answer, so
// the answer is SERVFAIL; with the checks off the same answer comes back.
// Changing servers keeps the running Unbound.
func TestBuildResolverDNSSEC(t *testing.T) {
	if _, err := exec.LookPath("unbound"); err != nil {
		t.Skip("unbound not installed")
	}
	var mu sync.Mutex
	asked := map[uint16]int{}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fake := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		asked[q.Question[0].Qtype]++
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(q)
		m.RecursionAvailable = true
		if q.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A 192.0.2.1")
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})}
	go fake.ActivateAndServe()
	defer fake.Shutdown()

	// Unbound for recursion, the checker and the bridge use this port
	// and the two after it.
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	if port > 65000 {
		port = 61000
	}
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Upstream.Mode = "forward"
	cfg.Upstream.Servers = []string{"udp://" + pc.LocalAddr().String()}
	cfg.Upstream.DNSSEC = true
	cfg.Upstream.Recursive.Port = port
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ask := func(set *resolverSet) int {
		t.Helper()
		q := new(dns.Msg)
		q.SetQuestion("example.com.", dns.TypeA)
		qctx, qcancel := context.WithTimeout(ctx, 5*time.Second)
		defer qcancel()
		r, err := set.resolver.Exchange(qctx, q)
		if err != nil {
			t.Fatal(err)
		}
		return r.Rcode
	}

	set, err := buildResolver(ctx, cfg, log, nil)
	if err != nil {
		t.Fatal(err)
	}
	if set.unbound == nil || set.unbound.kind != "validate" {
		t.Fatalf("no validating Unbound: %+v", set.unbound)
	}
	if rc := ask(set); rc != dns.RcodeServerFailure {
		t.Fatalf("unsigned answer: want SERVFAIL, got %s", dns.RcodeToString[rc])
	}
	mu.Lock()
	keys := asked[dns.TypeDNSKEY]
	mu.Unlock()
	if keys == 0 {
		t.Fatal("Unbound never asked the upstream for keys")
	}

	// New servers: same Unbound, bridge pointed at them.
	next := cfg
	next.Upstream.Servers = append([]string{"udp://" + pc.LocalAddr().String()}, cfg.Upstream.Servers...)
	set2, err := buildResolver(ctx, next, log, set.unbound)
	if err != nil {
		t.Fatal(err)
	}
	set.close(set2.unbound)
	if set2.unbound != set.unbound {
		t.Fatal("validating Unbound was restarted for a server change")
	}

	// Checks off: plain forwarding, the Unbound is stopped.
	off := cfg
	off.Upstream.DNSSEC = false
	set3, err := buildResolver(ctx, off, log, set2.unbound)
	if err != nil {
		t.Fatal(err)
	}
	set2.close(set3.unbound)
	if set3.unbound != nil {
		t.Fatal("plain forwarding kept an Unbound")
	}
	if rc := ask(set3); rc != dns.RcodeSuccess {
		t.Fatalf("plain forwarding: got %s", dns.RcodeToString[rc])
	}
	set3.close(nil)
}
