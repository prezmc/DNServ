package analytics

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDiagnose(t *testing.T) {
	up := func(server string, n int64, ms float64, un int64, ums float64) CauseUp {
		return CauseUp{Server: server, Now: UpCounts{Tries: n, N: n, Ms: ms * float64(n)}, Usual: UpCounts{Tries: un, N: un, Ms: ums * float64(un)}}
	}
	host := HostStat{Samples: 60, CPU: 0.1, CPUMax: 0.2, Proc: 0.01, ProcMax: 0.02, Load: 0.3, Cpus: 4}
	base := func(node string, ups ...CauseUp) SlowCause {
		return SlowCause{Node: node, Secs: 3600, UsualSecs: 7 * 86400, Queries: 1000, UsualQueries: 168000,
			Cached: CauseStat{N: 800, Ms: 80}, UsualCached: CauseStat{N: 100000, Ms: 10000},
			Lookups: CauseStat{N: 200, Ms: 200 * 150}, UsualLookups: CauseStat{N: 50000, Ms: 50000 * 20},
			Upstreams: ups, Host: host, UsualHost: host}
	}
	const a, b, cf = "tls://dns.quad9.net:853", "https://dns.quad9.net/dns-query", "https://cloudflare-dns.com/dns-query"
	first := func(f []Finding) Finding { return f[0] }

	// One provider slow both ways, machine fine.
	f := Diagnose([]SlowCause{base("n1", up(a, 100, 150, 1000, 15), up(b, 100, 140, 1000, 12))}, "", "")
	if g := first(f); g.Kind != "upstream" || g.Level != "likely" || !strings.Contains(g.Title, "quad9.net") {
		t.Errorf("one provider: %+v", f)
	}
	// Two providers slow: the network.
	f = Diagnose([]SlowCause{base("n1", up(a, 100, 150, 1000, 15), up(cf, 100, 140, 1000, 12))}, "", "")
	if g := first(f); g.Kind != "network" || g.Level != "likely" {
		t.Errorf("two providers: %+v", f)
	}
	// Cache answers slow and CPU busy: the machine.
	c := base("n1", up(a, 100, 18, 1000, 15))
	c.Cached.Ms = 800 * 5
	c.Host.CPU, c.Host.CPUMax = 0.92, 1
	f = Diagnose([]SlowCause{c}, "", "")
	if len(f) < 2 || f[0].Kind != "host" || f[0].Level != "likely" || f[1].Kind != "host" || f[1].Level != "likely" {
		t.Errorf("busy machine: %+v", f)
	}
	// Another node slow at the same time: shared cause.
	f = Diagnose([]SlowCause{base("n1", up(a, 100, 150, 1000, 15)), base("n2", up(a, 100, 150, 1000, 15))}, "n1", a)
	found := false
	for _, x := range f {
		found = found || (x.Kind == "node" && x.Level == "likely")
	}
	if !found {
		t.Errorf("other node: %+v", f)
	}
}

func TestHostSample(t *testing.T) {
	s := open(t, 30, 90)
	var h hostSampler
	now := time.Now()
	s.sampleHost(&h, now)
	s.sampleHost(&h, now.Add(time.Minute))
	st, err := s.hostStat(context.Background(), now.Unix(), now.Add(2*time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if st.Samples != 1 || st.Heap <= 0 || st.Cpus <= 0 {
		t.Errorf("host stat = %+v", st)
	}
}
