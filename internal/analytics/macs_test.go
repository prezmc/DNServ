package analytics

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/prezmc/dnserv/internal/querylog"
)

// A phone keeps its identity when DHCP moves it, and the address it left
// isn't counted as it once a laptop takes it over.
func TestDevicesByMAC(t *testing.T) {
	const phone, laptop = "aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:02"
	s := open(t, 30, 90)
	// Before hardware addresses were on: two lookups from .10.
	s.Record(entry(-30, "192.168.1.10", "old.example", querylog.Answered))
	s.Record(entry(-29, "192.168.1.10", "old.example", querylog.Answered))
	s.Flush()
	if s.hasMACs.Load() {
		t.Fatal("hardware addresses noted while off")
	}

	table := map[string]string{"192.168.1.10": phone}
	s.SetMACs(func(ip netip.Addr) (string, bool) { m, ok := table[ip.String()]; return m, ok })
	for i := range 5 {
		s.Record(entry(i, "192.168.1.10", "phone.example", querylog.Answered))
	}
	s.Flush()
	// An hour and a half later the phone is at .20 and a laptop has .10.
	table = map[string]string{"192.168.1.20": phone, "192.168.1.10": laptop}
	for i := range 3 {
		s.Record(entry(100+i, "192.168.1.20", "phone.example", querylog.Answered))
		s.Record(entry(100+i, "192.168.1.10", "laptop.example", querylog.Blocked))
	}
	s.Flush()

	for _, span := range []time.Duration{3 * time.Hour, 23 * time.Hour} { // individual queries, then hourly totals
		day := Query{From: base.Add(-time.Hour), To: base.Add(span - time.Hour)}
		q := day
		q.Kind, q.By = KindTop, TopClients
		r := run(t, s, q)
		got := map[string]int64{}
		for _, row := range r.Rows {
			got[row.Key] = row.Total
		}
		if got[phone] != 8 || got[laptop] != 3 || got["192.168.1.10"] != 2 || len(got) != 3 {
			t.Fatalf("%v: top clients = %v", span, got)
		}

		// The phone, saved with its hardware address and first address.
		q = day
		q.Kind, q.By, q.MACs, q.Clients = KindTop, TopDomains, []string{phone}, []string{"192.168.1.10"}
		r = run(t, s, q)
		names := map[string]int64{}
		for _, row := range r.Rows {
			names[row.Key] = row.Total
		}
		if names["phone.example"] != 8 || names["old.example"] != 2 || names["laptop.example"] != 0 {
			t.Fatalf("%v: phone's domains = %v", span, names)
		}

		// A device saved by IP address only keeps every lookup from it.
		q = day
		q.Kind, q.By, q.MACs, q.Clients = KindTop, TopDomains, nil, []string{"192.168.1.10"}
		r = run(t, s, q)
		if len(r.Rows) != 3 {
			t.Fatalf("%v: by address = %+v", span, r.Rows)
		}
	}

	// The query log shows the address each query came from.
	q := Query{Kind: KindSearch, From: base.Add(-time.Hour), To: base.Add(3 * time.Hour), MACs: []string{phone}, Limit: 100}
	r := run(t, s, q)
	var ips []string
	for _, e := range r.Entries {
		ips = append(ips, e.Client)
	}
	slices.Sort(ips)
	ips = slices.Compact(ips)
	if len(r.Entries) != 8 || !slices.Equal(ips, []string{"192.168.1.10", "192.168.1.20"}) {
		t.Fatalf("search = %d entries from %v", len(r.Entries), ips)
	}

	if ip, ok := s.LastIP(phone); !ok || ip.String() != "192.168.1.20" {
		t.Fatalf("last address = %v %v", ip, ok)
	}

	// Device reports follow the phone too.
	q = Query{Kind: KindReport, From: base.Add(-time.Hour), To: base.Add(23 * time.Hour), Limit: 50}
	r = run(t, s, q)
	found := false
	for _, d := range r.Report.Devices {
		if d.Client == phone {
			found = d.Total == 8
		}
	}
	if !found {
		t.Fatalf("report = %+v", r.Report.Devices)
	}

	if err := (&Query{Kind: KindSummary, From: base, To: base.Add(time.Hour), MACs: []string{"nope"}}).Validate(); err == nil {
		t.Fatal("a bad hardware address was accepted")
	}
}
