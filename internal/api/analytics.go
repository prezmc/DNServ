package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prezmc/dnserv/internal/analytics"
	"github.com/prezmc/dnserv/internal/config"
	"github.com/prezmc/dnserv/internal/filter"
	"github.com/prezmc/dnserv/internal/neighbors"
	"github.com/prezmc/dnserv/internal/store"
	"github.com/prezmc/dnserv/internal/threat"
	"github.com/prezmc/dnserv/internal/virustotal"
)

// PeerAnalytics is the cluster RPC name for analytics queries.
const PeerAnalytics = "analytics"

func (a *API) analyticsRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/analytics/summary", a.authed(store.PermDashboard, a.analyticsSummary))
	m.HandleFunc("GET /api/v1/analytics/top", a.authed(store.PermDashboard, a.analyticsTop))
	m.HandleFunc("GET /api/v1/analytics/performance", a.authed(store.PermDashboard, a.analyticsPerformance))
	m.HandleFunc("GET /api/v1/analytics/domain", a.authed(store.PermDashboard, a.analyticsDomain))
	m.HandleFunc("GET /api/v1/analytics/queries", a.authed(store.PermQueryLog, a.analyticsQueries))
	m.HandleFunc("GET /api/v1/analytics/export", a.authed(store.PermExport, a.analyticsExport))
	m.HandleFunc("GET /api/v1/analytics/alsoon", a.authed(store.PermDashboard, a.analyticsAlsoOn))
	// Lookups spend the owner's VirusTotal quota and send the name to
	// VirusTotal, so only people who can act on a domain can ask.
	m.HandleFunc("POST /api/v1/analytics/virustotal", a.authed(store.PermAllowBlock, a.virusTotalLookup))
	m.HandleFunc("GET /api/v1/virustotal", a.authed(store.PermDashboard, a.virusTotalStatus))
	m.HandleFunc("PUT /api/v1/virustotal", a.authed(store.PermLists, a.virusTotalSetKey))
	m.HandleFunc("PUT /api/v1/abusech", a.authed(store.PermLists, a.abuseCHSetKey))
	m.HandleFunc("GET /api/v1/analytics/risky", a.authed(store.PermDashboard, a.analyticsRisky))
	m.HandleFunc("GET /api/v1/analytics/intel", a.authed(store.PermDashboard, a.intelStatus))
	m.HandleFunc("GET /api/v1/analytics/flow", a.authed(store.PermDashboard, a.analyticsFlow))
	m.HandleFunc("GET /api/v1/analytics/security", a.authed(store.PermDashboard, a.analyticsSecurity))
	m.HandleFunc("GET /api/v1/analytics/cache", a.authed(store.PermDashboard, a.analyticsCache))
	m.HandleFunc("GET /api/v1/analytics/beacons", a.authed(store.PermDashboard, a.analyticsBeacons))
	m.HandleFunc("GET /api/v1/analytics/analyze", a.authed(store.PermQueryLog, a.analyticsAnalyze))
	m.HandleFunc("GET /api/v1/analytics/slow", a.authed(store.PermQueryLog, a.analyticsSlow))
	m.HandleFunc("POST /api/v1/analytics/dismiss", a.authed(store.PermAllowBlock, a.riskDismiss))
	m.HandleFunc("GET /api/v1/analytics/scoring", a.authed(store.PermDashboard, a.scoringInfo))
	m.HandleFunc("POST /api/v1/analytics/scoring/preview", a.authed(store.PermDashboard, a.scoringPreview))
}

// PeerHandler answers another node's analytics query from this node's
// history. Register it with the cluster under PeerAnalytics.
func (a *API) PeerHandler(ctx context.Context, body json.RawMessage) (any, error) {
	var q analytics.Query
	if err := json.Unmarshal(body, &q); err != nil {
		return nil, err
	}
	if a.Analytics == nil {
		return &analytics.Result{}, nil
	}
	return a.Analytics.Run(ctx, q)
}

// nodeAnswer says whether a node's history is in the result.
type nodeAnswer struct {
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Counts are this server's own totals for the query, so the dashboard
	// can show which server answered what. Set for kinds that count.
	Counts *analytics.Counts `json:"counts,omitempty"`
}

// ranges are the presets the dashboard offers: span and bucket size.
var ranges = map[string]struct {
	span time.Duration
	step int64
}{
	"15m": {15 * time.Minute, 60},
	"1h":  {time.Hour, 300},
	"24h": {24 * time.Hour, 3600},
	"7d":  {7 * 24 * time.Hour, 6 * 3600},
	"30d": {30 * 24 * time.Hour, 86400},
	"90d": {90 * 24 * time.Hour, 86400},
}

// parseQuery reads the range, device and limit shared by every view.
func (a *API) parseQuery(w http.ResponseWriter, r *http.Request, p *Principal, kind string) (analytics.Query, bool) {
	v := r.URL.Query()
	q := analytics.Query{Kind: kind}
	rg, ok := ranges[v.Get("range")]
	if v.Get("range") == "" {
		rg, ok = ranges["24h"], true
	}
	if !ok {
		writeErr(w, http.StatusBadRequest, "range must be 15m, 1h, 24h, 7d, 30d or 90d")
		return q, false
	}
	loc, _ := a.zone()
	now := a.now()
	q.To, q.From, q.Step = now, now.Add(-rg.span), rg.step
	if rg.step >= 3600 {
		// Whole hours, so the hourly totals line up; whole local days for
		// daily buckets.
		_, off := now.In(loc).Zone()
		q.Offset = int64(off)
		q.From = time.Unix((q.From.Unix()+q.Offset)/rg.step*rg.step-q.Offset, 0)
	}
	if c := v.Get("client"); c != "" {
		if !p.Can(store.PermQueryLog) {
			writeErr(w, http.StatusForbidden, "you don't have permission to see individual devices")
			return q, false
		}
		addrs, macs, err := a.clientKeys(c)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return q, false
		}
		q.Clients, q.MACs = addrs, macs
		if d, ok := a.Store.State().Devices[c]; ok {
			q.ClientIDs = slices.Clone(d.ClientIDs)
		}
		if len(q.Clients) == 0 && len(q.MACs) == 0 && len(q.ClientIDs) == 0 {
			q.Clients = []string{"-"} // a device with nothing to match: nothing, not everyone
		} else if len(q.Clients) == 0 && len(q.MACs) == 0 && kind != analytics.KindSearch {
			// Totals and top lists go by address; a device known only by
			// its ID has none of its own.
			q.Clients = []string{"-"}
		}
	}
	if n, err := strconv.Atoi(v.Get("limit")); err == nil && n > 0 {
		q.Limit = n
	}
	if c := v.Get("country"); c != "" {
		q.Country = strings.ToUpper(c)
	}
	return q, true
}

// clientKeys turns a device id, IP address or hardware address into
// the addresses and hardware addresses to look for.
func (a *API) clientKeys(c string) (addrs, macs []string, err error) {
	if d, ok := a.Store.State().Devices[c]; ok {
		return slices.Clone(d.Addrs), slices.Clone(d.MACs), nil
	}
	if m := neighbors.NormalizeMAC(c); m != "" && !strings.Contains(c, ".") {
		// A device the history knows by hardware address. Its named
		// device, if it has one, brings its saved addresses along.
		if d := a.deviceByMAC(a.Store.State(), m); d != nil {
			return slices.Clone(d.Addrs), slices.Clone(d.MACs), nil
		}
		return nil, []string{m}, nil
	}
	ip, err := netip.ParseAddr(c)
	if err != nil {
		return nil, nil, errors.New("client must be an IP address, hardware address or device id")
	}
	return []string{ip.Unmap().String()}, nil, nil
}

// ask runs a query on this node and every peer, and merges the answers.
func (a *API) ask(ctx context.Context, q analytics.Query, timeout time.Duration) (*analytics.Result, []nodeAnswer, error) {
	if err := q.Validate(); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var (
		parts []*analytics.Result
		nodes []nodeAnswer
		mu    sync.Mutex
		wg    sync.WaitGroup
	)
	self := "this server"
	if a.Cluster != nil {
		self = a.Cluster.Name()
	}
	if a.Analytics != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := a.Analytics.Run(ctx, q)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				nodes = append(nodes, nodeAnswer{Name: self, Error: err.Error()})
				return
			}
			parts = append(parts, res)
			nodes = append(nodes, nodeAnswer{Name: self, OK: true, Counts: res.Counts})
		}()
	}
	if a.Cluster != nil {
		// Ask peers for more than we show, so merged top lists are right
		// when a domain is near the cut-off on one node.
		pq := q
		if q.Kind == analytics.KindTop && q.Limit < 500 {
			pq.Limit = min(q.Limit*3, 500)
		}
		for _, rep := range a.Cluster.AskPeers(ctx, PeerAnalytics, pq) {
			n := nodeAnswer{Name: rep.Name}
			var res analytics.Result
			switch {
			case rep.Err != nil:
				n.Error = rep.Err.Error()
			case json.Unmarshal(rep.Body, &res) != nil:
				n.Error = "sent an answer this server doesn't understand"
			default:
				n.OK = true
				n.Counts = res.Counts
				mu.Lock()
				parts = append(parts, &res)
				mu.Unlock()
			}
			mu.Lock()
			nodes = append(nodes, n)
			mu.Unlock()
		}
	}
	wg.Wait()
	slices.SortFunc(nodes, func(x, y nodeAnswer) int {
		if x.Name == self {
			return -1
		}
		if y.Name == self {
			return 1
		}
		return strings.Compare(x.Name, y.Name)
	})
	res := analytics.Merge(q, parts)
	if q.Kind == analytics.KindSearch && len(q.Names) > 0 {
		// A node not yet updated ignores Names; keep only what was asked.
		want := map[string]bool{}
		for _, n := range q.Names {
			want[n] = true
		}
		res.Entries = slices.DeleteFunc(res.Entries, func(e analytics.Entry) bool { return !want[e.Name] })
	}
	return res, nodes, nil
}

func (a *API) askOrFail(w http.ResponseWriter, r *http.Request, q analytics.Query) (*analytics.Result, []nodeAnswer, bool) {
	res, nodes, err := a.ask(r.Context(), q, 4*time.Second)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, analytics.ErrBadQuery) {
			status = http.StatusBadRequest
		}
		writeErr(w, status, err.Error())
		return nil, nil, false
	}
	return res, nodes, true
}

// labeler names clients: the device name, else the router's name for it.
type labeler struct {
	a      *API
	st     *store.State
	names  map[string]string
	device map[string]string // address -> device id
}

func (a *API) newLabeler(ctx context.Context, addrs []string) *labeler {
	l := &labeler{a: a, st: a.Store.State(), names: map[string]string{}, device: map[string]string{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var ask []netip.Addr
	type macIP struct {
		mac string
		ip  netip.Addr
	}
	var macAsk []macIP
	for _, ad := range addrs {
		if _, done := l.names[ad]; done {
			continue
		}
		l.names[ad] = ""
		if d := a.deviceFor(l.st, ad); d != nil {
			l.names[ad], l.device[ad] = d.Name, d.ID
		} else if ip, err := netip.ParseAddr(ad); err == nil {
			ask = append(ask, ip)
		} else if neighbors.IsMAC(ad) {
			// A device known by hardware address: name it after the IP
			// address it has now (or had last), like any other.
			if ip, ok := a.ipOfMAC(ad); ok {
				if d := l.st.DeviceByAddr(ip.String()); d != nil && len(d.MACs) == 0 {
					l.names[ad], l.device[ad] = d.Name, d.ID
					continue
				}
				macAsk = append(macAsk, macIP{ad, ip})
			}
		}
	}
	for _, m := range macAsk {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := a.hostname(ctx, m.ip)
			mu.Lock()
			l.names[m.mac] = n
			mu.Unlock()
		}()
	}
	// Router names, in parallel with a short deadline.
	for _, ip := range ask {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := a.hostname(ctx, ip)
			mu.Lock()
			l.names[ip.String()] = n
			mu.Unlock()
		}()
	}
	wg.Wait()
	return l
}

// domainStatus says how the filter treats a domain right now, so the UI
// can offer Block, Allow or Undo.
type domainStatus struct {
	Blocked bool   `json:"blocked"`
	Allowed bool   `json:"allowed"`
	Custom  bool   `json:"custom,omitempty"` // by the owner's own rule
	Rule    string `json:"rule,omitempty"`
	List    string `json:"list,omitempty"`
}

func (a *API) statusOf(name string) domainStatus {
	if a.CheckDomain == nil {
		return domainStatus{}
	}
	m := a.CheckDomain(name)
	s := domainStatus{Blocked: m.Blocked, Allowed: m.Allowed}
	if m.Blocked || m.Allowed {
		s.Rule, s.List, s.Custom = m.Rule.Text(), m.Source, m.Source == "Custom rules"
	}
	return s
}

func (a *API) analyticsSummary(w http.ResponseWriter, r *http.Request, p *Principal) {
	q, ok := a.parseQuery(w, r, p, analytics.KindSummary)
	if !ok {
		return
	}
	res, nodes, ok := a.askOrFail(w, r, q)
	if !ok {
		return
	}
	// Count devices, not addresses: a named device may have several.
	st := a.Store.State()
	seen := map[string]bool{}
	for _, c := range res.Clients {
		if d := a.deviceFor(st, c); d != nil {
			seen["d:"+d.ID] = true
		} else {
			seen[c] = true
		}
	}
	counts := res.Counts
	if counts == nil {
		counts = &analytics.Counts{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from": q.From.UTC(), "to": q.To.UTC(), "step": q.Step,
		"counts": counts, "series": orEmpty(res.Series), "devices": len(seen),
		"detail": res.Detail, "stats": res.Stats, "nodes": nodes,
	})
}

func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// topRow is a top-list entry for the UI.
type topRow struct {
	analytics.Row
	Label    string        `json:"label,omitempty"`  // clients: device or router name
	DeviceID string        `json:"device,omitempty"` // clients: named device
	Addrs    []string      `json:"addrs,omitempty"`  // clients
	Now      *domainStatus `json:"now,omitempty"`    // domains: how it's treated now
	Risk     *threat.Risk  `json:"risk,omitempty"`   // domains: when there is any
	Type     *threat.Type  `json:"type,omitempty"`   // domains: when known
}

// withFlag raises a name's risk to what its answers showed.
func (a *API) withFlag(r threat.Risk, f *analytics.Flag) threat.Risk {
	if f == nil {
		return r
	}
	r.Reasons = append(r.Reasons, f.Reason)
	if f.Score > r.Score {
		// The answer check scores higher than the name, so it alone counts.
		r.Parts = []threat.Part{{What: f.Reason, Points: f.Score, Note: "answer check, higher than the name's " + strconv.Itoa(r.Score)}}
		r.Score = f.Score
		r.Level = a.Intel.Level(r.Score)
	}
	return r
}

// describe adds risk and type to a domain row.
func (a *API) describe(t *topRow) {
	if a.Intel == nil {
		return
	}
	if r := a.Intel.Score(t.Key); r.Score > 0 {
		t.Risk = &r
	}
	t.Type = a.Intel.TypeOf(t.Key)
}

func (a *API) analyticsTop(w http.ResponseWriter, r *http.Request, p *Principal) {
	q, ok := a.parseQuery(w, r, p, analytics.KindTop)
	if !ok {
		return
	}
	q.By = r.URL.Query().Get("by")
	if q.By == analytics.TopClients && !p.Can(store.PermQueryLog) {
		writeErr(w, http.StatusForbidden, "you don't have permission to see individual devices")
		return
	}
	res, nodes, ok := a.askOrFail(w, r, q)
	if !ok {
		return
	}
	out := []*topRow{}
	if q.By == analytics.TopClients {
		keys := make([]string, len(res.Rows))
		for i, row := range res.Rows {
			keys[i] = row.Key
		}
		l := a.newLabeler(r.Context(), keys)
		byDevice := map[string]*topRow{}
		for _, row := range res.Rows {
			if id := l.device[row.Key]; id != "" {
				if cur, ok := byDevice[id]; ok {
					cur.Total += row.Total
					cur.Blocked += row.Blocked
					cur.Addrs = append(cur.Addrs, row.Key)
					continue
				}
				t := &topRow{Row: row, Label: l.names[row.Key], DeviceID: id, Addrs: []string{row.Key}}
				t.Key = id
				byDevice[id] = t
				out = append(out, t)
				continue
			}
			out = append(out, &topRow{Row: row, Label: l.names[row.Key], Addrs: []string{row.Key}})
		}
		slices.SortStableFunc(out, func(x, y *topRow) int { return int(y.Total - x.Total) })
	} else if q.By == analytics.TopLists || q.By == analytics.TopCountries {
		for _, row := range res.Rows {
			out = append(out, &topRow{Row: row})
		}
	} else {
		for _, row := range res.Rows {
			s := a.statusOf(row.Key)
			t := &topRow{Row: row, Now: &s}
			a.describe(t)
			out = append(out, t)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"rows": out, "detail": res.Detail, "stats": res.Stats, "nodes": nodes})
}

func (a *API) analyticsDomain(w http.ResponseWriter, r *http.Request, p *Principal) {
	q, ok := a.parseQuery(w, r, p, analytics.KindDomain)
	if !ok {
		return
	}
	q.Name = filter.Normalize(strings.TrimSpace(r.URL.Query().Get("name")))
	if q.Name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	q.Limit = 50
	res, nodes, ok := a.askOrFail(w, r, q)
	if !ok {
		return
	}
	out := map[string]any{
		"name": q.Name, "from": q.From.UTC(), "to": q.To.UTC(), "step": q.Step,
		"counts": res.Counts, "series": orEmpty(res.Series), "now": a.statusOf(q.Name),
		"detail": res.Detail, "stats": res.Stats, "nodes": nodes,
	}
	if a.Intel != nil {
		var f *analytics.Flag
		if len(res.Flags) > 0 {
			f = &res.Flags[0]
		}
		out["risk"], out["type"] = a.withFlag(a.Intel.Score(q.Name), f), a.Intel.TypeOf(q.Name)
		out["feeds"] = a.Intel.Enabled()
	}
	out["answers"] = orEmpty(res.Answers)
	if a.Geo.Ready() {
		var cc []string
		for _, ans := range res.Answers {
			for _, s := range ans.IPs {
				if ip, err := netip.ParseAddr(s); err == nil {
					if c := a.Geo.Country(ip); c != "" && !slices.Contains(cc, c) {
						cc = append(cc, c)
					}
				}
			}
		}
		out["countries"] = orEmpty(cc)
	}
	if res.Rule != "" || res.List != "" {
		out["caught_by"] = map[string]string{"rule": res.Rule, "list": res.List}
	}
	if res.First != 0 {
		out["first_seen"], out["last_seen"] = time.Unix(res.First, 0).UTC(), time.Unix(res.Last, 0).UTC()
	}
	// Which devices asked is per-device detail.
	if p.Can(store.PermQueryLog) {
		keys := make([]string, len(res.Rows))
		for i, row := range res.Rows {
			keys[i] = row.Key
		}
		l := a.newLabeler(r.Context(), keys)
		devs := []topRow{}
		for _, row := range res.Rows {
			devs = append(devs, topRow{Row: row, Label: l.names[row.Key], DeviceID: l.device[row.Key], Addrs: []string{row.Key}})
		}
		out["devices"] = devs
	}
	writeJSON(w, http.StatusOK, out)
}

// analyticsAlsoOn lists the enabled lists with a rule for a name. It
// reads the saved list files, so it runs only when someone opens a domain.
func (a *API) analyticsAlsoOn(w http.ResponseWriter, r *http.Request, p *Principal) {
	name := filter.Normalize(strings.TrimSpace(r.URL.Query().Get("name")))
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if a.AlsoOn == nil {
		writeJSON(w, http.StatusOK, map[string]any{"name": name, "lists": []filter.ListHit{}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	hits := a.AlsoOn(ctx, name)
	if hits == nil {
		hits = []filter.ListHit{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "lists": hits, "partial": ctx.Err() != nil})
}

func (a *API) virusTotalStatus(w http.ResponseWriter, r *http.Request, p *Principal) {
	writeJSON(w, http.StatusOK, map[string]any{"configured": a.VirusTotal != nil && a.VirusTotal.Configured()})
}

// virusTotalSetKey stores (or, empty, removes) the owner's VirusTotal key.
// The key is never returned.
func (a *API) virusTotalSetKey(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		Key string `json:"key"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Key = strings.TrimSpace(in.Key)
	if len(in.Key) > 128 || strings.ContainsAny(in.Key, " \t\r\n") {
		writeErr(w, http.StatusBadRequest, "that doesn't look like a VirusTotal API key")
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpVirusTotalKey, p.Actor(), store.VirusTotalKey{Key: in.Key})); !ok {
		return
	}
	if a.VirusTotal != nil {
		a.VirusTotal.Forget()
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": in.Key != ""})
}

// virusTotalLookup asks VirusTotal about one domain. It runs only when
// someone clicks the button; nothing is sent otherwise.
func (a *API) virusTotalLookup(w http.ResponseWriter, r *http.Request, p *Principal) {
	name := filter.Normalize(strings.TrimSpace(r.URL.Query().Get("name")))
	if name == "" || !strings.Contains(name, ".") {
		writeErr(w, http.StatusBadRequest, "a domain name is required")
		return
	}
	if a.VirusTotal == nil {
		writeErr(w, http.StatusConflict, virustotal.ErrNoKey.Error())
		return
	}
	rep, cached, err := a.VirusTotal.Lookup(r.Context(), name)
	switch {
	case errors.Is(err, virustotal.ErrNoKey):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, virustotal.ErrBusy):
		writeErr(w, http.StatusTooManyRequests, err.Error())
	case err != nil:
		writeErr(w, http.StatusBadGateway, err.Error())
	default:
		writeJSON(w, http.StatusOK, map[string]any{"report": rep, "cached": cached})
	}
}

func (a *API) searchQuery(w http.ResponseWriter, r *http.Request, p *Principal) (analytics.Query, bool) {
	q, ok := a.parseQuery(w, r, p, analytics.KindSearch)
	if !ok {
		return q, false
	}
	v := r.URL.Query()
	q.Name, q.Result = v.Get("search"), v.Get("result")
	q.Before, _ = strconv.ParseInt(v.Get("before"), 10, 64)
	if lv := v.Get("risk"); lv != "" {
		least, ok := a.riskLevel(lv)
		if !ok {
			writeErr(w, http.StatusBadRequest, "risk must be low, medium or high")
			return q, false
		}
		names, ok := a.riskyNames(w, r, q, least)
		if !ok {
			return q, false
		}
		if len(names) == 0 {
			// Nothing that risky in the period: match nothing.
			names = []string{"."}
		}
		q.Names = names
	}
	return q, true
}

// riskLevel is the lowest score of a level of the Query log's risk filter.
func (a *API) riskLevel(lv string) (int, bool) {
	sc := config.DefaultRiskScoring()
	if a.Intel != nil {
		sc = a.Intel.Scoring()
	}
	switch lv {
	case "low":
		return 1, true
	case "medium":
		return sc.Medium, true
	case "high":
		return sc.High, true
	}
	return 0, false
}

// riskyNames lists the domains looked up in the query's period (and for
// its devices) that score at least least, riskiest first.
func (a *API) riskyNames(w http.ResponseWriter, r *http.Request, sq analytics.Query, least int) ([]string, bool) {
	if a.Intel == nil || !a.Intel.Enabled() {
		return nil, true
	}
	q := analytics.Query{Kind: analytics.KindTop, By: analytics.TopDomains, From: sq.From, To: sq.To, Step: sq.Step, Offset: sq.Offset,
		Clients: sq.Clients, Limit: 20000, Flags: true}
	res, _, ok := a.askOrFail(w, r, q)
	if !ok {
		return nil, false
	}
	flags := map[string]*analytics.Flag{}
	for i := range res.Flags {
		flags[res.Flags[i].Name] = &res.Flags[i]
	}
	score := map[string]int{}
	var names []string
	for _, row := range res.Rows {
		if s := a.withFlag(a.Intel.Score(row.Key), flags[row.Key]).Score; s >= least {
			score[row.Key] = s
			names = append(names, row.Key)
		}
	}
	slices.SortStableFunc(names, func(x, y string) int { return score[y] - score[x] })
	if len(names) > analytics.MaxNames {
		names = names[:analytics.MaxNames]
	}
	return names, true
}

func (a *API) analyticsQueries(w http.ResponseWriter, r *http.Request, p *Principal) {
	q, ok := a.searchQuery(w, r, p)
	if !ok {
		return
	}
	if q.Limit == 0 {
		q.Limit = 100
	}
	q.Limit = min(q.Limit, 1000)
	res, nodes, ok := a.askOrFail(w, r, q)
	if !ok {
		return
	}
	addrs := make([]string, len(res.Entries))
	for i, e := range res.Entries {
		addrs[i] = e.Client
	}
	l := a.newLabeler(r.Context(), addrs)
	// A device's encrypted-DNS ID names it under "#id".
	for _, e := range res.Entries {
		if e.ClientID == "" {
			continue
		}
		if _, ok := l.names["#"+e.ClientID]; !ok {
			l.names["#"+e.ClientID] = ""
			if d := l.st.DeviceByClientID(e.ClientID); d != nil {
				l.names["#"+e.ClientID] = d.Name
			}
		}
	}
	a.addCountries(res.Entries)
	// Flag risky domains so the log can mark them.
	risk := map[string]threat.Risk{}
	if a.Intel != nil {
		for _, e := range res.Entries {
			if _, done := risk[e.Name]; !done {
				risk[e.Name] = a.Intel.Score(e.Name)
			}
			// What this answer pointed to, as the history writer checks it.
			if len(e.IPs)+len(e.CNAMEs) > 0 {
				var ips []netip.Addr
				for _, s := range e.IPs {
					if ip, err := netip.ParseAddr(s); err == nil {
						ips = append(ips, ip)
					}
				}
				if sc, why := a.Intel.CheckAnswer(e.Name, ips, e.CNAMEs); sc > risk[e.Name].Score {
					risk[e.Name] = a.withFlag(risk[e.Name], &analytics.Flag{Name: e.Name, Reason: why, Score: sc})
				}
			}
		}
		maps.DeleteFunc(risk, func(_ string, r threat.Risk) bool { return r.Score == 0 })
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"queries": orEmpty(res.Entries), "device_names": l.names, "risk": risk,
		"detail": res.Detail, "nodes": nodes,
	})
}

// maxExport bounds a CSV export.
const maxExport = 50000

func (a *API) analyticsExport(w http.ResponseWriter, r *http.Request, p *Principal) {
	if !p.Can(store.PermQueryLog) {
		writeErr(w, http.StatusForbidden, "exporting queries also needs permission to see the query log")
		return
	}
	q, ok := a.searchQuery(w, r, p)
	if !ok {
		return
	}
	if q.Limit == 0 {
		q.Limit = maxExport
	}
	q.Limit = min(q.Limit, maxExport)
	res, _, err := a.ask(r.Context(), q, 15*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	addrs := make([]string, len(res.Entries))
	for i, e := range res.Entries {
		addrs[i] = e.Client
	}
	l := a.newLabeler(r.Context(), addrs)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="dnserv-queries-`+a.now().Format("2006-01-02-1504")+`.csv"`)
	cw := csv.NewWriter(w)
	a.addCountries(res.Entries)
	cw.Write([]string{"time", "server", "client", "device", "domain", "type", "result", "allowed_by_rule", "rcode", "answers", "ms", "rule", "list", "risk", "country"})
	scores := map[string]string{}
	for _, e := range res.Entries {
		sc, ok := scores[e.Name]
		if !ok && a.Intel != nil {
			sc = strconv.Itoa(a.Intel.Score(e.Name).Score)
			scores[e.Name] = sc
		}
		cw.Write([]string{e.Time, csvSafe(e.Node), csvSafe(e.Client), csvSafe(l.names[e.Client]), csvSafe(e.Name), e.Type, e.Result, strconv.FormatBool(e.Allowed),
			e.Rcode, strconv.Itoa(e.Answers), strconv.FormatFloat(e.Ms, 'f', 2, 64), csvSafe(e.Rule), csvSafe(e.List), sc, e.Country})
	}
	cw.Flush()
}

// addCountries fills in where each entry's answer points (location data
// on): the first address with a known country.
func (a *API) addCountries(es []analytics.Entry) {
	if !a.Geo.Ready() {
		return
	}
	for i := range es {
		for _, s := range es[i].IPs {
			if ip, err := netip.ParseAddr(s); err == nil {
				if c := a.Geo.Country(ip); c != "" {
					es[i].Country = c
					break
				}
			}
		}
	}
}

// csvSafe stops spreadsheet apps from running a cell as a formula.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// analyticsRisky lists the riskiest domains devices looked up in the
// period, across every node.
func (a *API) analyticsRisky(w http.ResponseWriter, r *http.Request, p *Principal) {
	q, ok := a.parseQuery(w, r, p, analytics.KindTop)
	if !ok {
		return
	}
	limit := q.Limit
	if limit == 0 {
		limit = 50
	}
	// Every domain seen (up to a generous cap), scored here.
	q.By, q.Limit, q.Flags = analytics.TopDomains, 20000, true
	res, nodes, ok := a.askOrFail(w, r, q)
	if !ok {
		return
	}
	out := []*topRow{}
	var queries int64
	if a.Intel != nil {
		flags := map[string]*analytics.Flag{}
		for i := range res.Flags {
			flags[res.Flags[i].Name] = &res.Flags[i]
		}
		for _, row := range res.Rows {
			risk := a.withFlag(a.Intel.Score(row.Key), flags[row.Key])
			if risk.Score < a.Intel.Scoring().Medium {
				continue
			}
			queries += row.Total
			s := a.statusOf(row.Key)
			out = append(out, &topRow{Row: row, Now: &s, Risk: &risk, Type: a.Intel.TypeOf(row.Key)})
		}
	}
	slices.SortStableFunc(out, func(x, y *topRow) int {
		if x.Risk.Score != y.Risk.Score {
			return y.Risk.Score - x.Risk.Score
		}
		return int(y.Total - x.Total)
	})
	domains := len(out)
	if len(out) > limit {
		out = out[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rows": out, "domains": domains, "queries": queries,
		"feeds": a.Intel != nil && a.Intel.Enabled(), "nodes": nodes,
	})
}

func (a *API) intelStatus(w http.ResponseWriter, r *http.Request, p *Principal) {
	if a.Intel == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "sources": []any{}})
		return
	}
	out := map[string]any{"enabled": a.Intel.Enabled(), "sources": a.Intel.Status(),
		"abusech_key": a.Store.State().AbuseCHKey != ""}
	if a.Geo != nil {
		out["geo"] = a.Geo.Status()
	}
	writeJSON(w, http.StatusOK, out)
}

// abuseCHSetKey stores (or, empty, removes) the abuse.ch Auth-Key for the
// URLhaus and ThreatFox feeds. The key is never returned.
func (a *API) abuseCHSetKey(w http.ResponseWriter, r *http.Request, p *Principal) {
	var in struct {
		Key string `json:"key"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	in.Key = strings.TrimSpace(in.Key)
	if len(in.Key) > 128 || strings.ContainsAny(in.Key, " \t\r\n/?#%") {
		writeErr(w, http.StatusBadRequest, "that doesn't look like an abuse.ch Auth-Key")
		return
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpAbuseCHKey, p.Actor(), store.AbuseCHKey{Key: in.Key})); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"configured": in.Key != ""})
}
