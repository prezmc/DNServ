package api

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/prezmc/dnserv/internal/analytics"
	"github.com/prezmc/dnserv/internal/querylog"
)

func TestSlowLookups(t *testing.T) {
	e := newEnv(t)
	e.now = time.Now()
	hs, err := analytics.Open(filepath.Join(t.TempDir(), "h.db"), func() string { return "alpha" }, 30, 90, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hs.Close() })
	e.api.Analytics = hs
	admin, _ := e.setupAdmin()

	tv, phone := netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("192.168.1.11")
	at := e.now.Add(-10 * time.Minute)
	const server = "tls://dns.quad9.net:853"
	hs.Record(querylog.Entry{Time: at, Client: tv, Name: "slow.example", Type: "A", Result: querylog.Answered, Rcode: "NOERROR", Duration: 300, Upstream: server})
	hs.Record(querylog.Entry{Time: at.Add(time.Second), Client: phone, Name: "slow.example", Type: "AAAA", Result: querylog.Answered, Rcode: "NOERROR", Duration: 200, Upstream: server})
	hs.Record(querylog.Entry{Time: at.Add(2 * time.Second), Client: phone, Name: "quick.example", Type: "A", Result: querylog.Answered, Rcode: "NOERROR", Duration: 4, Upstream: server})
	hs.Record(querylog.Entry{Time: at.Add(3 * time.Second), Client: phone, Name: "other.example", Type: "A", Result: querylog.Answered, Rcode: "NOERROR", Duration: 400, Upstream: "https://dns.quad9.net/dns-query"})
	hs.Flush()

	var got struct {
		Lookups int64             `json:"lookups"`
		Slow    int64             `json:"slow"`
		Rows    []analytics.Entry `json:"rows"`
		Reasons []slowCount       `json:"reasons"`
		Devices []slowCount       `json:"devices"`
	}
	from, to := at.Add(-time.Minute).Unix(), e.now.Unix()
	admin.want(200, "GET", fmt.Sprintf("/api/v1/analytics/slow?from=%d&to=%d&min_ms=100&server=%s", from, to, server), nil, &got)
	if got.Lookups != 3 || got.Slow != 2 || len(got.Rows) != 2 || got.Rows[0].Ms != 300 {
		t.Fatalf("got %+v", got)
	}
	if len(got.Reasons) != 1 || got.Reasons[0].Key != analytics.MissFirst || got.Reasons[0].N != 2 {
		t.Errorf("reasons = %+v", got.Reasons)
	}
	if len(got.Devices) != 2 {
		t.Errorf("devices = %+v", got.Devices)
	}
	admin.want(400, "GET", fmt.Sprintf("/api/v1/analytics/slow?from=%d&to=%d", to, from), nil, nil)
	admin.want(400, "GET", fmt.Sprintf("/api/v1/analytics/slow?from=%d&to=%d", from-8*86400, to), nil, nil)
}
