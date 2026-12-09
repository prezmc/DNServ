package analytics

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/prezmc/dnserv/internal/querylog"
)

func TestSlowLookups(t *testing.T) {
	s := open(t, 30, 90)
	up := func(sec int, name string, ttl uint32, ms float64, server string) querylog.Entry {
		e := entry(0, "192.168.1.10", name, querylog.Answered)
		e.Time = base.Add(time.Duration(sec) * time.Second)
		e.Duration, e.Upstream = ms, server
		e.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name + ".", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.IPv4(192, 0, 2, 1)}}
		return e
	}
	const a, b = "tls://dns.quad9.net:853", "https://dns.quad9.net/dns-query"
	// Earlier lookups, before the period, so reasons can be worked out.
	s.Record(up(-3600, "short.example", 20, 5, a))
	s.Record(up(-200, "long.example", 300, 5, a))
	s.Record(up(-7200, "expired.example", 600, 5, a))
	// The period starts at 0.
	s.Record(up(10, "new.example", 300, 150, a))    // first
	s.Record(up(20, "short.example", 20, 120, a))   // short cache time ran out
	s.Record(up(30, "long.example", 300, 200, a))   // should still have been cached
	s.Record(up(40, "expired.example", 600, 90, b)) // expired, other server
	s.Record(up(50, "fast.example", 300, 3, a))     // not slow
	f := entry(0, "192.168.1.20", "broken.example", querylog.Failed)
	f.Time, f.Duration = base.Add(60*time.Second), 2000
	s.Record(f)
	s.Flush()

	q := Query{Kind: KindSlow, From: base, To: base.Add(time.Hour), MinMs: 80, Limit: 100}
	r := Merge(q, []*Result{run(t, s, q)})
	if r.SlowTotals == nil || r.SlowTotals.Lookups != 6 || r.SlowTotals.Slow != 5 {
		t.Fatalf("totals = %+v", r.SlowTotals)
	}
	want := []struct{ name, miss string }{
		{"broken.example", MissFailed}, {"long.example", MissEarly}, {"new.example", MissFirst},
		{"short.example", MissShort}, {"expired.example", MissExpired},
	}
	if len(r.Entries) != len(want) {
		t.Fatalf("got %d entries: %+v", len(r.Entries), r.Entries)
	}
	for i, w := range want {
		if e := r.Entries[i]; e.Name != w.name || e.Miss != w.miss {
			t.Errorf("entry %d = %s %s, want %s %s", i, e.Name, e.Miss, w.name, w.miss)
		}
	}
	if e := r.Entries[1]; e.PrevAgo != 230 || e.PrevTTL == nil || *e.PrevTTL != 300 {
		t.Errorf("long.example prev = %d s, %v", e.PrevAgo, e.PrevTTL)
	}

	// One upstream server.
	q.Upstream = b
	r = Merge(q, []*Result{run(t, s, q)})
	if r.SlowTotals.Lookups != 1 || len(r.Entries) != 1 || r.Entries[0].Name != "expired.example" {
		t.Errorf("by server: %+v %+v", r.SlowTotals, r.Entries)
	}

	// Another node's name: nothing from this one.
	q.Upstream, q.Node = "", "node-b"
	r = Merge(q, []*Result{run(t, s, q)})
	if r.SlowTotals.Lookups != 0 || len(r.Entries) != 0 {
		t.Errorf("other node: %+v %+v", r.SlowTotals, r.Entries)
	}

	q.Node, q.To = "", base.Add(8*24*time.Hour)
	if _, err := s.Run(t.Context(), q); err == nil {
		t.Error("8 days accepted")
	}
}
