package analytics

import (
	"testing"
	"time"

	"github.com/prezmc/dnserv/internal/querylog"
)

func TestReportMerge(t *testing.T) {
	a, b := open(t, 30, 90), open(t, 30, 90)
	// The phone used both servers; the week before, only a.
	for i := 0; i < 3; i++ {
		a.Record(entry(-7*24*60+i, "192.168.1.10", "old.example", querylog.Answered))
	}
	for i := 0; i < 4; i++ {
		a.Record(entry(i, "192.168.1.10", "old.example", querylog.Answered))
		b.Record(entry(i, "192.168.1.10", "new.example", querylog.Blocked))
	}
	b.Record(entry(5, "192.168.1.11", "tv.example", querylog.Answered))
	a.Flush()
	b.Flush()
	q := Query{Kind: KindReport, From: base.Add(-time.Hour), To: base.Add(23 * time.Hour), Baseline: 14 * 86400}
	r := Merge(q, []*Result{run(t, a, q), run(t, b, q)})
	if r.Report == nil || len(r.Report.Devices) != 2 {
		t.Fatalf("report %+v", r.Report)
	}
	p := r.Report.Devices[0]
	if p.Client != "192.168.1.10" || p.Total != 8 || p.Blocked != 4 || p.Before != 3 || len(p.Names) != 2 {
		t.Fatalf("phone %+v", p)
	}
	for _, n := range p.Names {
		if n.Seen != (n.Name == "old.example") {
			t.Errorf("%s seen = %v", n.Name, n.Seen)
		}
	}
	if p.Hours[12] != 8 || p.Days[0] != 8 {
		t.Errorf("hours %v days %v", p.Hours, p.Days)
	}
	if r.Report.Since == 0 || r.Report.Since > base.Add(-7*24*time.Hour).Unix() {
		t.Errorf("since %d", r.Report.Since)
	}
}
