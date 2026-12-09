package api

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/prezmc/dnserv/internal/analytics"
	"github.com/prezmc/dnserv/internal/querylog"
	"github.com/prezmc/dnserv/internal/threat"
)

func TestReportPeriod(t *testing.T) {
	loc := time.FixedZone("X", 3600)
	from, to := reportPeriod(ReportWeekly, time.Date(2026, 12, 9, 15, 0, 0, 0, loc), loc) // a Wednesday
	if want := time.Date(2026, 12, 7, 0, 0, 0, 0, loc); !from.Equal(want) || !to.Equal(want.AddDate(0, 0, 7)) {
		t.Errorf("week = %v - %v", from, to)
	}
	from, _ = reportPeriod(ReportWeekly, time.Date(2026, 12, 6, 23, 0, 0, 0, loc), loc) // a Sunday
	if want := time.Date(2026, 11, 30, 0, 0, 0, 0, loc); !from.Equal(want) {
		t.Errorf("week of a Sunday starts %v", from)
	}
	from, to = reportPeriod(ReportMonthly, time.Date(2026, 12, 9, 15, 0, 0, 0, loc), loc)
	if !from.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, loc)) || !to.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, loc)) {
		t.Errorf("month = %v - %v", from, to)
	}
	if id := reportID(ReportWeekly, time.Date(2026, 12, 7, 0, 0, 0, 0, loc)); id != "week-2026-12-07" || !reportIDRe.MatchString(id) {
		t.Errorf("id %q", id)
	}
	if reportIDRe.MatchString("../week-2026-12-07") {
		t.Error("id pattern lets a path through")
	}
}

func TestDeviceReports(t *testing.T) {
	e := newEnv(t)
	// A Wednesday afternoon, so last week (Monday to Sunday) is complete.
	thisWeek, _ := reportPeriod(ReportWeekly, time.Now(), time.UTC)
	e.now = thisWeek.Add(60 * time.Hour)
	last := thisWeek.AddDate(0, 0, -7)
	hs, err := analytics.Open(filepath.Join(t.TempDir(), "h.db"), func() string { return "alpha" }, 30, 90, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hs.Close() })
	e.api.Analytics = hs
	e.api.ReportsDir = filepath.Join(t.TempDir(), "reports")
	dir := t.TempDir()
	for n, c := range map[string]string{
		"urlhaus.txt": "127.0.0.1 malware.example\n", "threatfox.txt": "", "phishingarmy.txt": "", "hagezi-tif.txt": "",
		"feodo.txt": "", "drop4.txt": "", "drop6.txt": "", "trackers.json": `{}`, "companies.json": `{}`,
	} {
		os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600)
	}
	in := threat.New(dir, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	in.SetEnabled(true)
	in.Refresh(context.Background(), false)
	e.api.Intel = in
	admin, _ := e.setupAdmin()

	phone, tv, tablet := netip.MustParseAddr("192.168.1.30"), netip.MustParseAddr("192.168.1.31"), netip.MustParseAddr("192.168.1.32")
	rec := func(at time.Time, c netip.Addr, name, res string, n int) {
		for i := 0; i < n; i++ {
			hs.Record(querylog.Entry{Time: at.Add(time.Duration(i) * time.Second), Client: c, Name: name, Type: "A", Result: res, Rcode: "NOERROR"})
		}
	}
	// Three weeks before: the phone and TV, quietly, every day.
	for d := 21; d >= 1; d-- {
		day := last.AddDate(0, 0, -d).Add(12 * time.Hour)
		rec(day, phone, "www.bbc.co.uk", querylog.Answered, 20)
		rec(day, tv, "api.netflix.com", querylog.Answered, 30)
	}
	// Last week: the phone is far busier, reaches a malware domain, keeps
	// trying TikTok (blocked) and uses new sites; the tablet is new.
	for d := 0; d < 7; d++ {
		day := last.AddDate(0, 0, d).Add(12 * time.Hour)
		rec(day, phone, "www.bbc.co.uk", querylog.Answered, 400)
		rec(day, phone, "www.tiktok.com", querylog.Blocked, 30)
		rec(day, tv, "api.netflix.com", querylog.Answered, 30)
		rec(day, tablet, "www.roblox.com", querylog.Answered, 10)
	}
	rec(last.Add(36*time.Hour), phone, "malware.example", querylog.Answered, 2)
	for _, s := range []string{"one.example", "two.example", "three.example", "four.example", "five.example"} {
		rec(last.Add(40*time.Hour), phone, "www."+s, querylog.Answered, 4)
	}
	hs.Flush()

	// Off by default: nothing is made.
	e.api.reportsDue(context.Background())
	var list struct {
		Weekly  bool            `json:"weekly"`
		Reports []ReportSummary `json:"reports"`
	}
	admin.want(200, "GET", "/api/v1/reports", nil, &list)
	if list.Weekly || len(list.Reports) != 0 {
		t.Fatalf("reports while off: %+v", list)
	}
	admin.want(200, "PATCH", "/api/v1/settings", map[string]any{"reports": map[string]bool{"weekly": true}, "blocked_services": []string{"tiktok"}}, nil)
	e.api.reportsDue(context.Background())
	admin.want(200, "GET", "/api/v1/reports", nil, &list)
	if !list.Weekly || len(list.Reports) != 1 || list.Reports[0].ID != reportID(ReportWeekly, last) {
		t.Fatalf("list = %+v", list)
	}
	var rep DeviceReport
	admin.want(200, "GET", "/api/v1/reports/"+list.Reports[0].ID, nil, &rep)
	if !rep.Compared || len(rep.Devices) != 3 || rep.Attention != 1 {
		t.Fatalf("report: compared %v, %d devices, %d need attention", rep.Compared, len(rep.Devices), rep.Attention)
	}
	byName := map[string]ReportDevice{}
	for _, d := range rep.Devices {
		byName[d.Name] = d
	}
	p := rep.Devices[0] // needing attention goes first
	if p.Name != "192.168.1.30" || p.Level != "high" {
		t.Fatalf("first device %s level %q", p.Name, p.Level)
	}
	kinds := []string{}
	for _, c := range p.Concerns {
		kinds = append(kinds, c.Kind)
	}
	for _, k := range []string{"risky", "services", "spike", "new-sites"} {
		if !slices.Contains(kinds, k) {
			t.Errorf("phone concerns %v lack %s", kinds, k)
		}
	}
	if p.Usual < 15 || p.Usual > 25 {
		t.Errorf("phone usual = %v a day", p.Usual)
	}
	if len(p.Categories) == 0 || p.TopBlocked[0].Name != "TikTok" {
		t.Errorf("phone categories %+v, blocked %+v", p.Categories, p.TopBlocked)
	}
	if tvr := byName["192.168.1.31"]; tvr.Level != "" || len(tvr.Concerns) != 0 {
		t.Errorf("steady TV flagged: %+v", tvr.Concerns)
	}
	if tab := byName["192.168.1.32"]; len(tab.Concerns) != 1 || tab.Concerns[0].Kind != "new-device" {
		t.Errorf("tablet concerns %+v", tab.Concerns)
	}
	// Made once only.
	e.api.reportsDue(context.Background())
	admin.want(200, "GET", "/api/v1/reports", nil, &list)
	if len(list.Reports) != 1 {
		t.Errorf("%d reports after a second run", len(list.Reports))
	}
	// The week so far, not saved.
	var pre DeviceReport
	admin.want(200, "GET", "/api/v1/reports/preview?kind=weekly", nil, &pre)
	if !pre.Preview || !pre.From.Equal(thisWeek) {
		t.Errorf("preview %v from %v", pre.Preview, pre.From)
	}
	admin.want(404, "GET", "/api/v1/reports/week-1999-01-04", nil, nil)
	admin.want(400, "GET", "/api/v1/reports/preview?kind=daily", nil, nil)
	// Clearing history takes the reports with it, and they aren't made
	// again from the emptied history.
	if err := e.api.ClearReports(); err != nil {
		t.Fatal(err)
	}
	e.api.reportsDue(context.Background())
	admin.want(200, "GET", "/api/v1/reports", nil, &list)
	if len(list.Reports) != 0 {
		t.Errorf("%d reports after clearing", len(list.Reports))
	}
}
