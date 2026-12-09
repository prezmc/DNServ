package analytics

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// The slow-lookups view answers "what was slow, who asked, and why wasn't
// it in the cache?" for one stretch of time: the slowest lookups that went
// upstream, each with the reason it missed the cache. It runs only when
// someone opens it, from the query history; nothing extra is recorded.

// slowLookback is how far back a slow lookup's earlier lookups are looked
// for, to say why it missed the cache.
const slowLookback = 24 * time.Hour

// maxSlowSpan is the longest period the view covers.
const maxSlowSpan = 7 * 24 * time.Hour

// MaxSlowRows is how many slow lookups one node lists.
const MaxSlowRows = 500

// SlowTotals count a node's lookups in the period.
type SlowTotals struct {
	Lookups int64   `json:"lookups"` // went upstream or failed
	Slow    int64   `json:"slow"`    // of those, at least MinMs
	MsSum   float64 `json:"ms_sum"`  // of all lookups, for the average
}

// slowLookups lists the slowest lookups in the period, with their miss reasons.
func (s *Store) slowLookups(ctx context.Context, q *Query, res *Result) error {
	cause, err := s.slowCause(ctx, q)
	if err != nil {
		return err
	}
	res.Causes = []SlowCause{*cause}
	if days, _ := s.Retention(); days == 0 {
		return nil
	}
	if q.Node != "" && q.Node != s.node() {
		res.SlowTotals = &SlowTotals{}
		return nil
	}
	w := ` WHERE t >= ? AND t < ? AND result IN (?, ?)`
	args := []any{q.From.UnixMicro(), q.To.UnixMicro(), codeAnswered, codeFailed}
	if q.Upstream != "" {
		w += ` AND upstream = ?`
		args = append(args, q.Upstream)
	}
	if len(q.Clients) > 0 {
		w += ` AND client IN (` + placeholders(len(q.Clients)) + `)`
		for _, c := range q.Clients {
			args = append(args, c)
		}
	}
	tot := &SlowTotals{}
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(ms), 0), COALESCE(SUM(ms >= ?), 0) FROM queries`+w,
		append([]any{q.MinMs}, args...)...).Scan(&tot.Lookups, &tot.MsSum, &tot.Slow)
	if err != nil {
		return err
	}
	res.SlowTotals = tot
	if tot.Slow == 0 {
		return nil
	}
	args = append(args, q.MinMs, min(q.Limit, MaxSlowRows))
	err = collect(ctx, s.db, `SELECT t, client, name, qtype, result, rcode, answers, ms, COALESCE(upstream, ''), COALESCE(client_id, ''), COALESCE(ttl, -1) FROM queries`+
		w+` AND ms >= ? ORDER BY ms DESC LIMIT ?`, args, func(r *sql.Rows) error {
		var e Entry
		var code int
		var ttl int64
		if err := r.Scan(&e.T, &e.Client, &e.Name, &e.Type, &code, &e.Rcode, &e.Answers, &e.Ms, &e.Upstream, &e.ClientID, &ttl); err != nil {
			return err
		}
		e.Result, e.Node = resultName(code), s.node()
		e.Time = time.UnixMicro(e.T).UTC().Format(time.RFC3339Nano)
		if ttl >= 0 {
			e.TTL = &ttl
		}
		res.Entries = append(res.Entries, e)
		return nil
	})
	if err != nil {
		return err
	}
	// Why each one missed the cache, from the same name and type's last
	// lookup before it on this server.
	st, err := s.db.PrepareContext(ctx, `SELECT t, result, COALESCE(ttl, -1) FROM queries
		WHERE name = ? AND t < ? AND t >= ? AND qtype = ? AND result IN (?, ?) ORDER BY t DESC LIMIT 1`)
	if err != nil {
		return err
	}
	defer st.Close()
	back := slowLookback.Microseconds()
	for i := range res.Entries {
		e := &res.Entries[i]
		if e.Result == resultName(codeFailed) {
			e.Miss = MissFailed
		}
		var t, ttl int64
		var code int
		switch err := st.QueryRowContext(ctx, e.Name, e.T, e.T-back, e.Type, codeAnswered, codeFailed).Scan(&t, &code, &ttl); {
		case err == sql.ErrNoRows:
			if e.Miss == "" {
				e.Miss = MissFirst
			}
			continue
		case err != nil:
			return err
		}
		e.PrevAgo = (e.T - t) / int64(time.Second/time.Microsecond)
		if ttl >= 0 {
			e.PrevTTL = &ttl
		}
		if e.Miss != "" {
			continue
		}
		switch {
		case code == codeFailed:
			e.Miss = MissFailed
		case ttl < 0:
			e.Miss = MissUnknown
		case e.PrevAgo < ttl:
			e.Miss = MissEarly
		case ttl < shortTTL:
			e.Miss = MissShort
		default:
			e.Miss = MissExpired
		}
	}
	return nil
}

func validSlow(q *Query) error {
	if q.MinMs < 0 {
		return fmt.Errorf("%w: min_ms must not be negative", ErrBadQuery)
	}
	if q.To.Sub(q.From) > maxSlowSpan {
		return fmt.Errorf("%w: slow lookups cover up to 7 days", ErrBadQuery)
	}
	return nil
}

func mergeSlowTotals(parts []*Result) *SlowTotals {
	var out *SlowTotals
	for _, p := range parts {
		if p == nil || p.SlowTotals == nil {
			continue
		}
		if out == nil {
			out = &SlowTotals{}
		}
		out.Lookups += p.SlowTotals.Lookups
		out.Slow += p.SlowTotals.Slow
		out.MsSum += p.SlowTotals.MsSum
	}
	return out
}
