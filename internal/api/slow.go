package api

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prezmc/dnserv/internal/analytics"
)

// The slow-lookups view backs each "Slow lookups" and "Upstream server
// slow" warning on the Performance page: which lookups were slow, which
// devices asked, and why the cache couldn't answer them. It is worked out
// from the query history when someone opens it.

type slowCount struct {
	Key    string  `json:"key"`
	Label  string  `json:"label,omitempty"`
	Device string  `json:"device,omitempty"`
	N      int64   `json:"n"`
	MsSum  float64 `json:"-"`
	MaxMs  float64 `json:"max_ms"`
	AvgMs  float64 `json:"avg_ms"`
}

// slowTally counts rows by key, busiest first.
type slowTally struct {
	order []string
	by    map[string]*slowCount
}

func (t *slowTally) add(key string, ms float64) *slowCount {
	if t.by == nil {
		t.by = map[string]*slowCount{}
	}
	c := t.by[key]
	if c == nil {
		c = &slowCount{Key: key}
		t.by[key] = c
		t.order = append(t.order, key)
	}
	c.N++
	c.MsSum += ms
	c.MaxMs = max(c.MaxMs, ms)
	return c
}

func (t *slowTally) list(n int) []slowCount {
	out := make([]slowCount, 0, len(t.order))
	for _, k := range t.order {
		c := *t.by[k]
		c.AvgMs = c.MsSum / float64(c.N)
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b slowCount) int {
		if a.N != b.N {
			return int(b.N - a.N)
		}
		return strings.Compare(a.Key, b.Key)
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (a *API) analyticsSlow(w http.ResponseWriter, r *http.Request, p *Principal) {
	v := r.URL.Query()
	from, err1 := strconv.ParseInt(v.Get("from"), 10, 64)
	to, err2 := strconv.ParseInt(v.Get("to"), 10, 64)
	if err1 != nil || err2 != nil || from >= to {
		writeErr(w, http.StatusBadRequest, "from and to must be unix seconds, from before to")
		return
	}
	minMs := 0.0
	if s := v.Get("min_ms"); s != "" {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || f < 0 || f > 60000 {
			writeErr(w, http.StatusBadRequest, "min_ms must be 0 to 60000")
			return
		}
		minMs = f
	}
	q := analytics.Query{Kind: analytics.KindSlow, From: time.Unix(from, 0), To: time.Unix(to, 0),
		Node: v.Get("node"), Upstream: v.Get("server"), MinMs: minMs, Limit: analytics.MaxSlowRows}
	if c := v.Get("client"); c != "" {
		addrs, macs, err := a.clientKeys(c)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		q.Clients, q.MACs = addrs, macs
		if len(addrs) == 0 && len(macs) == 0 {
			q.Clients = []string{"-"}
		}
	}
	res, nodes, ok := a.askOrFail(w, r, q)
	if !ok {
		return
	}
	tot := res.SlowTotals
	if tot == nil {
		tot = &analytics.SlowTotals{}
	}
	addrs := make([]string, len(res.Entries))
	for i, e := range res.Entries {
		addrs[i] = e.Client
	}
	l := a.newLabeler(r.Context(), addrs)
	var reasons, devices, domains, upstreams slowTally
	for _, e := range res.Entries {
		reasons.add(e.Miss, e.Ms)
		dk := e.Client
		if id := l.device[e.Client]; id != "" {
			dk = id
		}
		d := devices.add(dk, e.Ms)
		d.Label, d.Device = l.names[e.Client], l.device[e.Client]
		domains.add(e.Name, e.Ms)
		if e.Upstream != "" {
			upstreams.add(e.Upstream, e.Ms)
		}
	}
	avg := 0.0
	if tot.Lookups > 0 {
		avg = tot.MsSum / float64(tot.Lookups)
	}
	c := a.Effective().Cache
	writeJSON(w, http.StatusOK, map[string]any{
		"from": from, "to": to, "min_ms": minMs, "node": q.Node, "server": q.Upstream,
		"lookups": tot.Lookups, "slow": tot.Slow, "avg_ms": avg,
		"rows": orEmpty(res.Entries), "device_names": l.names,
		"reasons": reasons.list(10), "devices": devices.list(10), "domains": domains.list(10), "upstreams": upstreams.list(10),
		"detail": res.Detail, "nodes": nodes,
		"findings": orEmpty(analytics.Diagnose(res.Causes, q.Node, q.Upstream)), "causes": orEmpty(res.Causes),
		"cache": map[string]any{
			"enabled": c.Enabled, "max_entries": c.MaxEntries, "prefetch": c.Prefetch, "persist": c.Persist,
			"min_ttl": int64(c.MinTTL / time.Second), "max_ttl": int64(c.MaxTTL / time.Second),
			"serve_stale": int64(c.ServeStale / time.Second),
		},
	})
}
