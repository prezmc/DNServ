package analytics

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"
)

// KindReport gathers what each device did in a period, for the weekly and
// monthly device reports. It reads the hourly totals only (they are kept
// longest), so it runs in the background and never near the query path.
const KindReport = "report"

// Report limits.
const (
	// ReportNames is how many domains per device a node sends by default
	// (its busiest, blocked and flagged ones first).
	ReportNames    = 1000
	maxReportNames = 3000
	maxReportSpan  = 32 * 24 * time.Hour
	maxReportBase  = 63 * 24 * 3600
)

// DeviceActivity is one client's activity on one node, or merged.
type DeviceActivity struct {
	Client string `json:"client"`
	Counts
	// Before is the client's lookups in the baseline before the period,
	// and BeforeFrom the first hour (unix seconds) it was seen there (0:
	// not seen).
	Before     int64 `json:"before"`
	BeforeFrom int64 `json:"before_from,omitempty"`
	// Hours are lookups by local hour of day; Days by day of the period.
	Hours []int64 `json:"hours"`
	Days  []int64 `json:"days"`
	// Names are the busiest domains (capped); NamesTotal counts them all.
	Names      []ActivityName `json:"names"`
	NamesTotal int            `json:"names_total"`
}

// ActivityName is how often a device looked a domain up. Seen says it
// also did in the baseline.
type ActivityName struct {
	Name    string `json:"n"`
	Total   int64  `json:"t"`
	Blocked int64  `json:"b,omitempty"`
	Seen    bool   `json:"s,omitempty"`
}

// ReportData is the answer to a report query.
type ReportData struct {
	Devices []DeviceActivity `json:"devices"`
	// Since is the oldest hour (unix seconds) of hourly totals the node
	// keeps, so callers know how far back "new" can be judged.
	Since int64 `json:"since,omitempty"`
}

func validReport(q *Query) error {
	if q.To.Sub(q.From) > maxReportSpan {
		return fmt.Errorf("%w: a report covers at most 32 days", ErrBadQuery)
	}
	if q.Baseline < 0 || q.Baseline > maxReportBase {
		return fmt.Errorf("%w: baseline must be at most 63 days", ErrBadQuery)
	}
	if q.Limit == 20 { // Validate's default: not asked for
		q.Limit = ReportNames
	}
	q.Limit = min(q.Limit, maxReportNames)
	return nil
}

// report answers a KindReport query from the hourly totals.
func (s *Store) report(ctx context.Context, q *Query, res *Result) error {
	out := &ReportData{}
	res.Report = out
	if _, statsDays := s.Retention(); statsDays == 0 {
		return nil
	}
	from, to := q.From.Unix()/3600, (q.To.Unix()+3599)/3600
	base := (q.From.Unix() - q.Baseline) / 3600
	days := int((q.To.Unix() - q.From.Unix() + 86399) / 86400)
	// Local day number of the period's first hour, so days follow the
	// owner's midnight.
	day0 := (q.From.Unix() + q.Offset) / 86400
	var since sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MIN(hour) FROM hourly`).Scan(&since); err != nil {
		return err
	}
	out.Since = since.Int64 * 3600

	devs := map[string]*DeviceActivity{}
	dev := func(c string) *DeviceActivity {
		d := devs[c]
		if d == nil {
			d = &DeviceActivity{Client: c, Hours: make([]int64, 24), Days: make([]int64, days)}
			devs[c] = d
		}
		return d
	}
	w, args := " WHERE hour >= ? AND hour < ?", []any{from, to}
	if len(q.Clients) > 0 {
		w += " AND client IN (" + placeholders(len(q.Clients)) + ")"
		for _, c := range q.Clients {
			args = append(args, c)
		}
	}
	// Totals by result, hour of day and day, in one pass over the hours.
	err := collect(ctx, s.db, `SELECT client, hour, result, SUM(n), SUM(ms) FROM hourly`+w+` GROUP BY client, hour, result`, args, func(r *sql.Rows) error {
		var (
			c       string
			hour, n int64
			result  int
			ms      float64
		)
		if err := r.Scan(&c, &hour, &result, &n, &ms); err != nil {
			return err
		}
		d := dev(c)
		d.add(result, n, ms)
		local := hour*3600 + q.Offset
		d.Hours[(local/3600)%24] += n
		if i := local/86400 - day0; i >= 0 && int(i) < len(d.Days) {
			d.Days[i] += n
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Domains per device.
	names := map[string][]ActivityName{}
	err = collect(ctx, s.db, `SELECT client, name, SUM(n), SUM(CASE WHEN result = ? THEN n ELSE 0 END) FROM hourly`+w+` GROUP BY client, name`,
		append([]any{codeBlocked}, args...), func(r *sql.Rows) error {
			var c string
			var a ActivityName
			if err := r.Scan(&c, &a.Name, &a.Total, &a.Blocked); err != nil {
				return err
			}
			names[c] = append(names[c], a)
			return nil
		})
	if err != nil {
		return err
	}
	// Flagged answers in the period are always kept, however rare.
	flagged := map[string]bool{}
	err = collect(ctx, s.db, `SELECT name FROM flagged WHERE t >= ? AND t < ?`, []any{q.From.UnixMicro(), q.To.UnixMicro()}, func(r *sql.Rows) error {
		var n string
		err := r.Scan(&n)
		flagged[n] = true
		return err
	})
	if err != nil {
		return err
	}
	for c, list := range names {
		d := dev(c)
		d.NamesTotal = len(list)
		// Keep the busiest, but make room for blocked and flagged names,
		// which are what a report is most often about.
		slices.SortFunc(list, func(a, b ActivityName) int {
			ka, kb := flagged[a.Name], flagged[b.Name]
			if ka != kb {
				if ka {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(b.Total, a.Total); c != 0 {
				return c
			}
			return cmp.Compare(a.Name, b.Name)
		})
		if len(list) > q.Limit {
			keep := list[:q.Limit*3/4]
			rest := list[q.Limit*3/4:]
			slices.SortStableFunc(rest, func(a, b ActivityName) int { return cmp.Compare(b.Blocked, a.Blocked) })
			list = append(keep, rest[:q.Limit-len(keep)]...)
		}
		d.Names = list
	}
	// The baseline: how busy each device was before, and which of its
	// domains it already looked up.
	if q.Baseline > 0 {
		bw, bargs := " WHERE hour >= ? AND hour < ?", []any{base, from}
		if len(q.Clients) > 0 {
			bw += " AND client IN (" + placeholders(len(q.Clients)) + ")"
			for _, c := range q.Clients {
				bargs = append(bargs, c)
			}
		}
		err = collect(ctx, s.db, `SELECT client, SUM(n), MIN(hour) FROM hourly`+bw+` GROUP BY client`, bargs, func(r *sql.Rows) error {
			var c string
			var n, first int64
			if err := r.Scan(&c, &n, &first); err != nil {
				return err
			}
			if d := devs[c]; d != nil {
				d.Before, d.BeforeFrom = n, first*3600
			}
			return nil
		})
		if err != nil {
			return err
		}
		for c, d := range devs {
			if d.Before == 0 || len(d.Names) == 0 {
				continue
			}
			idx := make(map[string]int, len(d.Names))
			for i, a := range d.Names {
				idx[a.Name] = i
			}
			err := collect(ctx, s.db, `SELECT DISTINCT name FROM hourly WHERE client = ? AND hour >= ? AND hour < ?`, []any{c, base, from}, func(r *sql.Rows) error {
				var n string
				if err := r.Scan(&n); err != nil {
					return err
				}
				if i, ok := idx[n]; ok {
					d.Names[i].Seen = true
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
	}
	for _, d := range devs {
		out.Devices = append(out.Devices, *d)
	}
	slices.SortFunc(out.Devices, func(a, b DeviceActivity) int { return cmp.Compare(a.Client, b.Client) })
	return nil
}

// mergeReports adds up each node's activity per client.
func mergeReports(parts []*Result) *ReportData {
	out := &ReportData{}
	devs := map[string]*DeviceActivity{}
	names := map[string]map[string]*ActivityName{}
	for _, p := range parts {
		if p == nil || p.Report == nil {
			continue
		}
		if p.Report.Since > 0 && (out.Since == 0 || p.Report.Since < out.Since) {
			out.Since = p.Report.Since
		}
		for _, d := range p.Report.Devices {
			cur := devs[d.Client]
			if cur == nil {
				c := DeviceActivity{Client: d.Client, Hours: make([]int64, 24), Days: make([]int64, len(d.Days))}
				cur = &c
				devs[d.Client] = cur
				names[d.Client] = map[string]*ActivityName{}
			}
			cur.Counts.merge(d.Counts)
			cur.Before += d.Before
			if d.BeforeFrom > 0 && (cur.BeforeFrom == 0 || d.BeforeFrom < cur.BeforeFrom) {
				cur.BeforeFrom = d.BeforeFrom
			}
			for i, n := range d.Hours {
				if i < 24 {
					cur.Hours[i] += n
				}
			}
			if len(d.Days) > len(cur.Days) {
				cur.Days = append(cur.Days, make([]int64, len(d.Days)-len(cur.Days))...)
			}
			for i, n := range d.Days {
				cur.Days[i] += n
			}
			// Distinct names can't be summed across nodes; the largest
			// node's count is the best floor.
			cur.NamesTotal = max(cur.NamesTotal, d.NamesTotal)
			m := names[d.Client]
			for _, a := range d.Names {
				if x := m[a.Name]; x != nil {
					x.Total += a.Total
					x.Blocked += a.Blocked
					x.Seen = x.Seen || a.Seen
				} else {
					c := a
					m[a.Name] = &c
				}
			}
		}
	}
	for c, d := range devs {
		for _, a := range names[c] {
			d.Names = append(d.Names, *a)
		}
		slices.SortFunc(d.Names, func(a, b ActivityName) int {
			if c := cmp.Compare(b.Total, a.Total); c != 0 {
				return c
			}
			return cmp.Compare(a.Name, b.Name)
		})
		d.NamesTotal = max(d.NamesTotal, len(d.Names))
		out.Devices = append(out.Devices, *d)
	}
	slices.SortFunc(out.Devices, func(a, b DeviceActivity) int { return cmp.Compare(a.Client, b.Client) })
	return out
}
