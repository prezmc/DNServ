package analytics

import (
	"context"
	"database/sql"
	"time"
)

// What else was going on in a slow spell, on one node, next to what is
// usual there (the 7 days before), so the view can point at a likely
// cause: the upstream servers, the network, or the machine itself. It
// all comes from the per-5-minute totals and the host samples.

// causeBaseline is the period before the slow spell taken as usual.
const causeBaseline = 7 * 24 * time.Hour

// CauseStat is a count and its total milliseconds.
type CauseStat struct {
	N  int64   `json:"n"`
	Ms float64 `json:"ms"`
}

// CauseUp is one upstream server in the slow spell and usually.
type CauseUp struct {
	Server string   `json:"server"`
	Now    UpCounts `json:"now"`
	Usual  UpCounts `json:"usual"`
}

// UpCounts are an upstream server's tries and answers.
type UpCounts struct {
	Tries    int64   `json:"tries"`
	Errors   int64   `json:"errors"`
	Timeouts int64   `json:"timeouts"`
	N        int64   `json:"n"`
	Ms       float64 `json:"ms"`
}

// SlowCause is one node's side of a slow spell.
type SlowCause struct {
	Node string `json:"node"`
	// Seconds covered by the spell and by the baseline that has data.
	Secs      int64 `json:"secs"`
	UsualSecs int64 `json:"usual_secs"`
	// Queries counts every answer; Cached and Lookups their times.
	Queries      int64     `json:"queries"`
	UsualQueries int64     `json:"usual_queries"`
	Cached       CauseStat `json:"cached"`
	UsualCached  CauseStat `json:"usual_cached"`
	Lookups      CauseStat `json:"lookups"`
	UsualLookups CauseStat `json:"usual_lookups"`
	Upstreams    []CauseUp `json:"upstreams"`
	Host         HostStat  `json:"host"`
	UsualHost    HostStat  `json:"usual_host"`
}

func (s *Store) slowCause(ctx context.Context, q *Query) (*SlowCause, error) {
	c := &SlowCause{Node: s.node(), Upstreams: []CauseUp{}}
	if s.perfDays() == 0 {
		return c, nil
	}
	lo, hi := q.From.Unix()/slotSecs, (q.To.Unix()+slotSecs-1)/slotSecs
	blo := q.From.Add(-causeBaseline).Unix() / slotSecs
	c.Secs = (hi - lo) * slotSecs
	// The baseline counts only from the first slot with data, so a new
	// install isn't compared with empty days.
	var first sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MIN(slot) FROM perf WHERE slot >= ? AND slot < ?`, blo, lo).Scan(&first); err != nil {
		return nil, err
	}
	if first.Valid {
		c.UsualSecs = (lo - first.Int64) * slotSecs
	}
	totals := func(from, to int64, all *int64, cached, look *CauseStat) error {
		return collect(ctx, s.db, `SELECT result, SUM(n), SUM(ms) FROM perf WHERE slot >= ? AND slot < ? GROUP BY result`, []any{from, to}, func(r *sql.Rows) error {
			var code int
			var n int64
			var ms float64
			if err := r.Scan(&code, &n, &ms); err != nil {
				return err
			}
			*all += n
			switch code {
			case codeCached, codeStale:
				cached.N += n
				cached.Ms += ms
			case codeAnswered:
				look.N += n
				look.Ms += ms
			}
			return nil
		})
	}
	if err := totals(lo, hi, &c.Queries, &c.Cached, &c.Lookups); err != nil {
		return nil, err
	}
	if err := totals(blo, lo, &c.UsualQueries, &c.UsualCached, &c.UsualLookups); err != nil {
		return nil, err
	}
	ups := map[string]*CauseUp{}
	var order []string
	ups2 := func(from, to int64, usual bool) error {
		return collect(ctx, s.db, `SELECT server, SUM(tries), SUM(errors), SUM(timeouts), SUM(n), SUM(ms) FROM upstream_perf WHERE slot >= ? AND slot < ? GROUP BY server`,
			[]any{from, to}, func(r *sql.Rows) error {
				var server string
				var u UpCounts
				if err := r.Scan(&server, &u.Tries, &u.Errors, &u.Timeouts, &u.N, &u.Ms); err != nil {
					return err
				}
				cu := ups[server]
				if cu == nil {
					if usual {
						return nil // only servers asked during the spell
					}
					cu = &CauseUp{Server: server}
					ups[server] = cu
					order = append(order, server)
				}
				if usual {
					cu.Usual = u
				} else {
					cu.Now = u
				}
				return nil
			})
	}
	if err := ups2(lo, hi, false); err != nil {
		return nil, err
	}
	if err := ups2(blo, lo, true); err != nil {
		return nil, err
	}
	for _, k := range order {
		c.Upstreams = append(c.Upstreams, *ups[k])
	}
	var err error
	if c.Host, err = s.hostStat(ctx, lo*slotSecs, hi*slotSecs); err != nil {
		return nil, err
	}
	if c.UsualHost, err = s.hostStat(ctx, blo*slotSecs, lo*slotSecs); err != nil {
		return nil, err
	}
	return c, nil
}
