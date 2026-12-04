package server

import (
	"testing"

	"github.com/miekg/dns"
)

func TestZonesLongestMatch(t *testing.T) {
	a, b := &fakeResolver{}, &fakeResolver{}
	z := NewZones(map[string]Resolver{"corp.example": a, "lab.corp.example": b})
	cases := map[string]Resolver{
		"corp.example":             a,
		"intranet.corp.example":    a,
		"x.lab.corp.example":       b,
		"lab.corp.example":         b,
		"a.b.c.d.lab.corp.example": b,
		"example":                  nil,
		"notcorp.example":          nil,
		"":                         nil,
	}
	for name, want := range cases {
		if got := z.For(name); got != want {
			t.Errorf("For(%q) = %v, want %v", name, got, want)
		}
	}
	if (*Zones)(nil).For("corp.example") != nil || NewZones(nil) != nil {
		t.Fatal("nil zones must forward nothing")
	}
}

func TestForwardZones(t *testing.T) {
	up, work, router := &fakeResolver{}, &fakeResolver{}, &routerResolver{}
	s, addr := newTestServer(t, nil, up)
	s.SetLocalDNS(router)
	s.SetForwardZones(NewZones(map[string]Resolver{"corp.example": work, "corp": work, "10.in-addr.arpa": work}))

	if r := query(t, addr, "wiki.corp.example", dns.TypeA, "udp"); len(r.Answer) != 1 {
		t.Fatalf("forwarded name: %v", r)
	}
	// A local-only suffix and a private reverse zone go to the forwarded
	// servers, not the router.
	query(t, addr, "files.corp", dns.TypeA, "udp")
	query(t, addr, "5.0.0.10.in-addr.arpa", dns.TypePTR, "udp")
	if work.calls.Load() != 3 || up.calls.Load() != 0 || router.calls.Load() != 0 {
		t.Fatalf("calls: work %d, upstream %d, router %d", work.calls.Load(), up.calls.Load(), router.calls.Load())
	}
	// Cached like anything else.
	query(t, addr, "wiki.corp.example", dns.TypeA, "udp")
	if work.calls.Load() != 3 {
		t.Fatal("forwarded answer was not cached")
	}
	// Other names still go upstream, and the router still gets .lan.
	query(t, addr, "example.com", dns.TypeA, "udp")
	query(t, addr, "nas.lan", dns.TypeA, "udp")
	if up.calls.Load() != 1 || router.calls.Load() != 1 {
		t.Fatalf("calls: upstream %d, router %d", up.calls.Load(), router.calls.Load())
	}
	// Still filtered.
	s.SetForwardZones(NewZones(map[string]Resolver{"ads.example": work}))
	if r := query(t, addr, "x.ads.example", dns.TypeA, "udp"); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.IsUnspecified() == false {
		t.Fatalf("forwarded but blocked name should get the block answer: %v", r)
	}
	// Changing the zones drops cached answers.
	s.SetForwardZones(nil)
	query(t, addr, "wiki.corp.example", dns.TypeA, "udp")
	if up.calls.Load() != 2 {
		t.Fatalf("after removing the zone, the name should go upstream (upstream calls %d)", up.calls.Load())
	}
}
