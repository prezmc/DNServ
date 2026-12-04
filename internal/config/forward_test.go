package config

import "testing"

func TestNormalizeForwardZones(t *testing.T) {
	got, err := NormalizeForwardZones([]ForwardZone{
		{Domain: "Corp.Example.", Servers: []string{"10.0.0.53", " 10.0.0.54:5353 ", "", "tls://dns.corp.example"}},
		{Domain: "*.lab.home", Servers: []string{"fd00::53", "[fd00::54]:53"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Domain != "corp.example" || got[1].Domain != "lab.home" {
		t.Fatalf("domains: %+v", got)
	}
	want := []string{"udp://10.0.0.53:53", "udp://10.0.0.54:5353", "tls://dns.corp.example"}
	for i, w := range want {
		if got[0].Servers[i] != w {
			t.Fatalf("server %d = %q, want %q", i, got[0].Servers[i], w)
		}
	}
	if got[1].Servers[0] != "udp://[fd00::53]:53" || got[1].Servers[1] != "udp://[fd00::54]:53" {
		t.Fatalf("v6: %v", got[1].Servers)
	}
	for _, bad := range [][]ForwardZone{
		{{Domain: "corp.example"}},
		{{Domain: "bad domain", Servers: []string{"10.0.0.1"}}},
		{{Domain: "a.example", Servers: []string{"ftp://x"}}},
		{{Domain: "a.example", Servers: []string{"dns.corp"}}},
		{{Domain: "localhost", Servers: []string{"10.0.0.1"}}},
		{{Domain: "a.example", Servers: []string{"10.0.0.1"}}, {Domain: "A.example.", Servers: []string{"10.0.0.2"}}},
	} {
		if _, err := NormalizeForwardZones(bad); err == nil {
			t.Errorf("want an error for %+v", bad)
		}
	}
}
