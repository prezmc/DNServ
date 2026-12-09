package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prezmc/dnserv/internal/analytics"
	"github.com/prezmc/dnserv/internal/filter"
	"github.com/prezmc/dnserv/internal/store"
	"github.com/prezmc/dnserv/internal/threat"
)

// Device reports: once a week and/or once a month (an admin turns them
// on), every server sums up what each device did in the period that just
// ended and keeps the result in data_dir/reports. They are made in the
// background from the hourly history, so they cost the DNS path nothing,
// and each server makes its own copy (asking the others for their
// history) so reports survive losing any one server.

// Report kinds.
const (
	ReportWeekly  = "weekly"
	ReportMonthly = "monthly"
)

// How many reports of each kind are kept, and other limits.
const (
	keepWeekly    = 26
	keepMonthly   = 24
	reportDevices = 250
	reportTimeout = 2 * time.Minute
	// A device needs this many lookups before its habits are judged.
	reportMinLookups = 50
)

// DeviceReport is one period's report.
type DeviceReport struct {
	ID        string       `json:"id"`
	Kind      string       `json:"kind"`
	From      time.Time    `json:"from"`
	To        time.Time    `json:"to"`
	Generated time.Time    `json:"generated"`
	Zone      string       `json:"zone"`
	Preview   bool         `json:"preview,omitempty"` // the period so far, not saved
	Nodes     []nodeAnswer `json:"nodes"`
	// HistorySince is the oldest hour any server keeps; "new" and "usual"
	// need history from before the period.
	HistorySince int64 `json:"history_since,omitempty"`
	// Compared says devices were compared with the weeks before.
	Compared  bool           `json:"compared"`
	Lookups   int64          `json:"lookups"`
	Blocked   int64          `json:"blocked"`
	Attention int            `json:"attention"` // devices that need a look
	Devices   []ReportDevice `json:"devices"`
	More      int            `json:"more,omitempty"` // quiet devices left out
}

// ReportDevice is one device's part of a report.
type ReportDevice struct {
	Key     string   `json:"key"` // device id, or the address of an unnamed one
	Name    string   `json:"name"`
	Addrs   []string `json:"addrs"`
	Group   string   `json:"group,omitempty"`
	Lookups int64    `json:"lookups"`
	Blocked int64    `json:"blocked"`
	Cached  int64    `json:"cached"`
	Local   int64    `json:"local"`
	Domains int      `json:"domains"`
	// PerDay is lookups per day this period; Usual per day before (0:
	// unknown).
	PerDay     float64 `json:"per_day"`
	Usual      float64 `json:"usual,omitempty"`
	ActiveDays int     `json:"active_days"`
	Hours      []int64 `json:"hours"`
	Days       []int64 `json:"days"`
	// Categories and Services share the allowed lookups; Blocked lists
	// what was blocked most.
	Categories []Share    `json:"categories"`
	Services   []Share    `json:"services"`
	TopBlocked []Share    `json:"top_blocked"`
	New        []Share    `json:"new,omitempty"` // sites not seen before
	NewCount   int        `json:"new_count,omitempty"`
	Risky      []RiskName `json:"risky,omitempty"`
	Concerns   []Concern  `json:"concerns"`
	// Level is the worst concern: "high", "medium", "info" or "".
	Level string `json:"level"`
}

// Share is a count for one category, service or site.
type Share struct {
	Name     string `json:"name"`
	N        int64  `json:"n"`
	Category string `json:"category,omitempty"`
	Domain   string `json:"domain,omitempty"` // its busiest domain, to open
}

// RiskName is a risky domain a device looked up.
type RiskName struct {
	Name      string      `json:"name"`
	N         int64       `json:"n"`
	Blocked   int64       `json:"blocked"`
	Risk      threat.Risk `json:"risk"`
	Dismissed bool        `json:"dismissed,omitempty"`
}

// Concern is something about a device worth a look.
type Concern struct {
	Level  string   `json:"level"` // high, medium, info
	Kind   string   `json:"kind"`
	Title  string   `json:"title"`
	Detail string   `json:"detail,omitempty"`
	Names  []string `json:"names,omitempty"`
}

var concernRank = map[string]int{"high": 3, "medium": 2, "info": 1}

// ReportSummary is a report in the list.
type ReportSummary struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	Generated time.Time `json:"generated"`
	Devices   int       `json:"devices"`
	Attention int       `json:"attention"`
	Lookups   int64     `json:"lookups"`
}

// reportPeriod is the period of a kind that contains t, in loc.
func reportPeriod(kind string, t time.Time, loc *time.Location) (from, to time.Time) {
	t = t.In(loc)
	day := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
	if kind == ReportMonthly {
		from = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, loc)
		return from, from.AddDate(0, 1, 0)
	}
	back := (int(day.Weekday()) + 6) % 7 // days since Monday
	from = day.AddDate(0, 0, -back)
	return from, from.AddDate(0, 0, 7)
}

func reportID(kind string, from time.Time) string {
	if kind == ReportMonthly {
		return "month-" + from.Format("2006-01")
	}
	return "week-" + from.Format("2006-01-02")
}

var reportIDRe = regexp.MustCompile(`^(week-\d{4}-\d{2}-\d{2}|month-\d{4}-\d{2})$`)

func (a *API) reportsDir() string { return a.ReportsDir }

// reportsState remembers failed attempts so a broken period isn't retried
// every minute.
type reportsState struct {
	mu     sync.Mutex
	failed map[string]time.Time
}

// RunReports makes each enabled report soon after its period ends. Only
// the latest finished period of each kind is made; older ones are not
// back-filled.
func (a *API) RunReports(ctx context.Context) {
	if a.ReportsDir == "" || a.Analytics == nil {
		return
	}
	t := time.NewTimer(2 * time.Minute) // let the cluster settle after a start
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.reportsDue(ctx)
		t.Reset(time.Minute)
	}
}

func (a *API) reportsDue(ctx context.Context) {
	cfg := a.Effective().Analytics.Reports
	loc, _ := a.zone()
	now := a.now()
	for _, kind := range []string{ReportWeekly, ReportMonthly} {
		if kind == ReportWeekly && !cfg.Weekly || kind == ReportMonthly && !cfg.Monthly {
			continue
		}
		cur, _ := reportPeriod(kind, now, loc)
		// The hourly totals of the last hour are written within seconds;
		// wait a few minutes past midnight to be sure.
		if now.Sub(cur) < 5*time.Minute {
			continue
		}
		from, _ := reportPeriod(kind, cur.Add(-time.Hour), loc)
		id := reportID(kind, from)
		if a.reportExists(id) || !from.After(a.reportsCleared()) && !a.reportsCleared().IsZero() {
			continue
		}
		a.reports.mu.Lock()
		if a.reports.failed == nil {
			a.reports.failed = map[string]time.Time{}
		}
		last, failed := a.reports.failed[id]
		a.reports.mu.Unlock()
		if failed && now.Sub(last) < 30*time.Minute {
			continue
		}
		rep, err := a.makeReport(ctx, kind, from, cur, false)
		if err == nil {
			err = a.saveReport(rep)
		}
		if err != nil {
			a.reports.mu.Lock()
			a.reports.failed[id] = now
			a.reports.mu.Unlock()
			a.Log.Warn("device report failed", "report", id, "err", err)
			continue
		}
		a.Log.Info("device report made", "report", id, "devices", len(rep.Devices), "attention", rep.Attention)
		a.pruneReports(kind)
	}
}

// reportExists says a period's report is saved, or was deleted on purpose
// (a ".skip" marker), so the loop doesn't make it again.
func (a *API) reportExists(id string) bool {
	for _, ext := range []string{".json", ".skip"} {
		if _, err := os.Stat(filepath.Join(a.reportsDir(), id+ext)); err == nil {
			return true
		}
	}
	return false
}

// reportsCleared is when all history was last cleared: reports of periods
// before then are not made again (they would come out empty).
func (a *API) reportsCleared() time.Time {
	b, err := os.ReadFile(filepath.Join(a.reportsDir(), "cleared"))
	if err != nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(string(b)))
	return t
}

// ClearReports deletes this server's saved reports, with its history.
func (a *API) ClearReports() error {
	if a.ReportsDir == "" {
		return nil
	}
	es, err := os.ReadDir(a.ReportsDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range es {
		if strings.HasSuffix(e.Name(), ".json") || strings.HasSuffix(e.Name(), ".skip") {
			os.Remove(filepath.Join(a.ReportsDir, e.Name()))
		}
	}
	if err := os.MkdirAll(a.ReportsDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(a.ReportsDir, "cleared"), []byte(a.now().UTC().Format(time.RFC3339)), 0o600)
}

func (a *API) saveReport(rep *DeviceReport) error {
	if err := os.MkdirAll(a.reportsDir(), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	p := filepath.Join(a.reportsDir(), rep.ID+".json")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	os.Remove(filepath.Join(a.reportsDir(), rep.ID+".skip"))
	return nil
}

// listReports returns saved reports, newest first.
func (a *API) listReports() []ReportSummary {
	out := []ReportSummary{}
	es, _ := os.ReadDir(a.reportsDir())
	for _, e := range es {
		id := strings.TrimSuffix(e.Name(), ".json")
		if !strings.HasSuffix(e.Name(), ".json") || !reportIDRe.MatchString(id) {
			continue
		}
		rep, err := a.loadReport(id)
		if err != nil {
			continue
		}
		out = append(out, ReportSummary{ID: rep.ID, Kind: rep.Kind, From: rep.From, To: rep.To, Generated: rep.Generated,
			Devices: len(rep.Devices) + rep.More, Attention: rep.Attention, Lookups: rep.Lookups})
	}
	slices.SortFunc(out, func(x, y ReportSummary) int {
		return cmp.Or(y.To.Compare(x.To), cmp.Compare(x.Kind, y.Kind))
	})
	return out
}

func (a *API) loadReport(id string) (*DeviceReport, error) {
	if !reportIDRe.MatchString(id) {
		return nil, os.ErrNotExist
	}
	b, err := os.ReadFile(filepath.Join(a.reportsDir(), id+".json"))
	if err != nil {
		return nil, err
	}
	var rep DeviceReport
	if err := json.Unmarshal(b, &rep); err != nil {
		return nil, err
	}
	return &rep, nil
}

func (a *API) pruneReports(kind string) {
	keep := keepWeekly
	if kind == ReportMonthly {
		keep = keepMonthly
	}
	n := 0
	for _, s := range a.listReports() {
		if s.Kind != kind {
			continue
		}
		if n++; n > keep {
			os.Remove(filepath.Join(a.reportsDir(), s.ID+".json"))
		}
	}
}

// makeReport asks every server for the period's activity and sums it up
// per device.
func (a *API) makeReport(ctx context.Context, kind string, from, to time.Time, preview bool) (*DeviceReport, error) {
	loc, zone := a.zone()
	_, off := from.In(loc).Zone()
	base := 28 * 24 * time.Hour
	if kind == ReportMonthly {
		base = 56 * 24 * time.Hour
	}
	q := analytics.Query{Kind: analytics.KindReport, From: from, To: to, Offset: int64(off), Baseline: int64(base.Seconds()), Limit: analytics.ReportNames}
	res, nodes, err := a.ask(ctx, q, reportTimeout)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(nodes, func(n nodeAnswer) bool { return n.OK }) {
		return nil, errors.New("no server answered")
	}
	rep := &DeviceReport{ID: reportID(kind, from), Kind: kind, From: from, To: to, Generated: a.now(), Zone: zone, Preview: preview, Nodes: nodes, Devices: []ReportDevice{}}
	data := res.Report
	if data == nil {
		data = &analytics.ReportData{}
	}
	rep.HistorySince = data.Since
	// Judging "usual" and "new" needs a week of history before the period.
	rep.Compared = data.Since > 0 && data.Since <= from.Add(-7*24*time.Hour).Unix()

	// Group addresses into devices.
	addrs := make([]string, 0, len(data.Devices))
	for _, d := range data.Devices {
		addrs = append(addrs, d.Client)
	}
	lab := a.newLabeler(ctx, addrs)
	st := lab.st
	type group struct {
		key, name string
		acts      []analytics.DeviceActivity
	}
	groups := map[string]*group{}
	for _, d := range data.Devices {
		key, name := d.Client, lab.names[d.Client]
		if id := lab.device[d.Client]; id != "" {
			key = id
		}
		if name == "" {
			name = d.Client
		}
		g := groups[key]
		if g == nil {
			g = &group{key: key, name: name}
			groups[key] = g
		}
		g.acts = append(g.acts, d)
	}
	days := max(to.Sub(from).Hours()/24, 1/24.0)
	if preview {
		days = max(a.now().Sub(from).Hours()/24, 1/24.0)
	}
	for _, g := range groups {
		d := a.reportDevice(g.key, g.name, g.acts, rep, days, base, st)
		rep.Lookups += d.Lookups
		rep.Blocked += d.Blocked
		rep.Devices = append(rep.Devices, d)
	}
	slices.SortFunc(rep.Devices, func(x, y ReportDevice) int {
		return cmp.Or(concernRank[y.Level]-concernRank[x.Level], cmp.Compare(y.Lookups, x.Lookups), cmp.Compare(x.Name, y.Name))
	})
	for _, d := range rep.Devices {
		if concernRank[d.Level] >= concernRank["medium"] {
			rep.Attention++
		}
	}
	if len(rep.Devices) > reportDevices {
		rep.More = len(rep.Devices) - reportDevices
		rep.Devices = rep.Devices[:reportDevices]
	}
	return rep, nil
}

// blockedServices names the catalog services blocked for a device: for
// the whole household, by its group, or by one of its group's schedules.
// Only tries at these count as "kept trying blocked apps"; a blocklist
// catching an app's tracker is not the same thing.
func (a *API) blockedServices(st *store.State, key string) map[string]bool {
	ids := slices.Clone(a.Effective().Filtering.BlockedServices)
	if dev, ok := st.Devices[key]; ok && dev.Group != "" {
		if g, ok := st.Groups[dev.Group]; ok {
			ids = append(ids, g.Services...)
			for _, sc := range g.Schedules {
				ids = append(ids, sc.Services...)
			}
		}
	}
	m := map[string]bool{}
	for _, id := range ids {
		if s, ok := filter.ServiceByID(id); ok {
			m[s.Name] = true
		}
	}
	return m
}

func (a *API) reportDevice(key, name string, acts []analytics.DeviceActivity, rep *DeviceReport, days float64, base time.Duration, st *store.State) ReportDevice {
	d := ReportDevice{Key: key, Name: name, Hours: make([]int64, 24), Concerns: []Concern{}}
	if dev, ok := st.Devices[key]; ok {
		if g, ok := st.Groups[dev.Group]; ok && dev.Group != "" {
			d.Group = g.Name
		}
	}
	var before, beforeFrom int64
	names := map[string]*analytics.ActivityName{}
	for _, x := range acts {
		d.Addrs = append(d.Addrs, x.Client)
		d.Lookups += x.Total
		d.Blocked += x.Blocked
		d.Cached += x.Cached
		d.Local += x.Local
		before += x.Before
		if x.BeforeFrom > 0 && (beforeFrom == 0 || x.BeforeFrom < beforeFrom) {
			beforeFrom = x.BeforeFrom
		}
		for i, n := range x.Hours {
			if i < 24 {
				d.Hours[i] += n
			}
		}
		if len(x.Days) > len(d.Days) {
			d.Days = append(d.Days, make([]int64, len(x.Days)-len(d.Days))...)
		}
		for i, n := range x.Days {
			d.Days[i] += n
		}
		d.Domains = max(d.Domains, x.NamesTotal)
		for _, nm := range x.Names {
			if cur := names[nm.Name]; cur != nil {
				cur.Total += nm.Total
				cur.Blocked += nm.Blocked
				cur.Seen = cur.Seen || nm.Seen
			} else {
				c := nm
				names[nm.Name] = &c
			}
		}
	}
	slices.Sort(d.Addrs)
	d.Domains = max(d.Domains, len(names))
	for _, n := range d.Days {
		if n > 0 {
			d.ActiveDays++
		}
	}
	d.PerDay = float64(d.Lookups) / days
	// Usual: lookups per day in the weeks before, counted from when the
	// device first showed up there (and only with a week of it).
	if rep.Compared && beforeFrom > 0 {
		span := float64(rep.From.Unix()-max(beforeFrom, rep.From.Unix()-int64(base.Seconds()))) / 86400
		if span >= 7 {
			d.Usual = float64(before) / span
		}
	}

	// What it did, by category, service and site.
	cats, svcs, blocked, sites := map[string]int64{}, map[string]*Share{}, map[string]*Share{}, map[string]*Share{}
	siteSeen := map[string]bool{}
	tried := map[string]*Share{}
	var risky []RiskName
	medium, high := 0, 0
	if a.Intel != nil {
		s := a.Intel.Scoring()
		medium, high = s.Medium, s.High
	}
	add := func(m map[string]*Share, k, cat, domain string, n int64) {
		if s := m[k]; s != nil {
			s.N += n
		} else {
			m[k] = &Share{Name: k, N: n, Category: cat, Domain: domain}
		}
	}
	dismissed := st.Dismissed
	blockedSvc := a.blockedServices(st, key)
	for nm, x := range names {
		var t *threat.Type
		if a.Intel != nil {
			t = a.Intel.TypeOf(nm)
		}
		c := threat.CategoryOf(nm, t)
		svc := c.Service
		if svc == "" && t != nil && t.Company != "" {
			svc = threat.ShortCompany(t.Company)
		}
		site := siteOf(nm)
		if svc == "" {
			svc = site
		}
		allowed := x.Total - x.Blocked
		if allowed > 0 {
			cats[c.Name] += allowed
			add(svcs, svc, c.Name, nm, allowed)
		}
		if x.Blocked > 0 {
			add(blocked, svc, c.Name, nm, x.Blocked)
			if c.Service != "" && blockedSvc[c.Service] {
				add(tried, c.Service, c.Name, nm, x.Blocked)
			}
		}
		add(sites, site, c.Name, nm, x.Total)
		if x.Seen {
			siteSeen[site] = true
		}
		if a.Intel != nil && medium > 0 {
			r := a.Intel.Score(nm)
			if r.Score >= medium {
				at, ok := dismissed[nm]
				risky = append(risky, RiskName{Name: nm, N: x.Total, Blocked: x.Blocked, Risk: r, Dismissed: ok && !at.Before(rep.From)})
			}
		}
	}
	for k, n := range cats {
		if k == threat.CatOther {
			continue
		}
		d.Categories = append(d.Categories, Share{Name: k, N: n})
	}
	sortShares := func(s []Share) []Share {
		slices.SortFunc(s, func(x, y Share) int { return cmp.Or(cmp.Compare(y.N, x.N), cmp.Compare(x.Name, y.Name)) })
		return s
	}
	vals := func(m map[string]*Share, limit int) []Share {
		out := []Share{}
		for _, s := range m {
			out = append(out, *s)
		}
		out = sortShares(out)
		if len(out) > limit {
			out = out[:limit]
		}
		return out
	}
	d.Categories = sortShares(d.Categories)
	if len(d.Categories) > 8 {
		d.Categories = d.Categories[:8]
	}
	if other := cats[threat.CatOther]; other > 0 {
		d.Categories = append(d.Categories, Share{Name: threat.CatOther, N: other})
	}
	d.Services = vals(svcs, 10)
	d.TopBlocked = vals(blocked, 6)

	// New sites: none of their names were looked up by this device in
	// the weeks before (needs comparable history, and the device itself).
	if rep.Compared && before > 0 {
		var fresh []Share
		for k, s := range sites {
			if !siteSeen[k] && s.N >= 3 && !strings.HasSuffix(k, ".arpa") {
				fresh = append(fresh, *s)
			}
		}
		fresh = sortShares(fresh)
		d.NewCount = len(fresh)
		if len(fresh) > 8 {
			fresh = fresh[:8]
		}
		d.New = fresh
	}

	slices.SortFunc(risky, func(x, y RiskName) int {
		return cmp.Or(y.Risk.Score-x.Risk.Score, cmp.Compare(y.N, x.N), cmp.Compare(x.Name, y.Name))
	})
	if len(risky) > 10 {
		risky = risky[:10]
	}
	d.Risky = risky
	d.Concerns = reportConcerns(&d, risky, tried, rep, high)
	if d.Concerns == nil {
		d.Concerns = []Concern{}
	}
	for _, c := range d.Concerns {
		if concernRank[c.Level] > concernRank[d.Level] {
			d.Level = c.Level
		}
	}
	return d
}

// reportConcerns lists what is worth a look about a device, worst first.
// The rules are deliberately plain so the report can say why.
func reportConcerns(d *ReportDevice, risky []RiskName, tried map[string]*Share, rep *DeviceReport, high int) []Concern {
	var out []Concern
	period := "this week"
	if rep.Kind == ReportMonthly {
		period = "this month"
	}
	// Risky domains that got answers are the most important.
	var reached, stopped []string
	worst := ""
	for _, r := range risky {
		if r.Dismissed {
			continue
		}
		if r.N > r.Blocked {
			reached = append(reached, r.Name)
			if r.Risk.Score >= high && high > 0 {
				worst = "high"
			}
		} else {
			stopped = append(stopped, r.Name)
		}
	}
	if len(reached) > 0 {
		lv := cmp.Or(worst, "medium")
		out = append(out, Concern{Level: lv, Kind: "risky", Title: plural(len(reached), "risky domain", "risky domains") + " answered",
			Detail: "Malware or phishing feeds, or how the name looks, flag these. Check what the device was doing, and block them if they aren't expected.",
			Names:  firstN(reached, 5)})
	}
	if len(stopped) > 0 {
		out = append(out, Concern{Level: "info", Kind: "risky-blocked", Title: plural(len(stopped), "risky domain", "risky domains") + " tried, all blocked",
			Names: firstN(stopped, 5)})
	}
	// Blocked apps it kept trying to reach.
	var tries []Share
	for _, s := range tried {
		if s.N >= 10 {
			tries = append(tries, *s)
		}
	}
	slices.SortFunc(tries, func(x, y Share) int { return cmp.Or(cmp.Compare(y.N, x.N), cmp.Compare(x.Name, y.Name)) })
	if len(tries) > 0 {
		lv := "info"
		if tries[0].N >= 100 {
			lv = "medium"
		}
		var parts []string
		for _, s := range tries[:min(len(tries), 4)] {
			parts = append(parts, fmt.Sprintf("%s (%s)", s.Name, plural(int(s.N), "try", "tries")))
		}
		out = append(out, Concern{Level: lv, Kind: "services", Title: "Kept trying blocked apps",
			Detail: strings.Join(parts, ", ") + ". The app may be installed and retrying in the background, or someone is trying to use it."})
	}
	if d.Lookups >= reportMinLookups {
		// Much busier than usual.
		if d.Usual > 0 && d.PerDay >= 2*d.Usual && d.PerDay-d.Usual >= 300 {
			out = append(out, Concern{Level: "medium", Kind: "spike", Title: fmt.Sprintf("%.1f× busier than usual", d.PerDay/d.Usual),
				Detail: fmt.Sprintf("About %s lookups a day %s, against %s a day in the weeks before.", fmtCount(d.PerDay), period, fmtCount(d.Usual))})
		}
		// One very busy day.
		if day, n, med := busiestDay(d.Days); n >= 1000 && med > 0 && float64(n) >= 3*med {
			out = append(out, Concern{Level: "info", Kind: "busy-day", Title: "One unusually busy day",
				Detail: fmt.Sprintf("%s had %s lookups, %.0f× a typical day.", rep.From.AddDate(0, 0, day).Format("Monday 2 January"), fmtCount(float64(n)), float64(n)/med)})
		}
		// Most of its traffic overnight.
		var night int64
		for h := 0; h < 5; h++ {
			night += d.Hours[h]
		}
		if night >= 500 && float64(night) >= 0.35*float64(d.Lookups) {
			out = append(out, Concern{Level: "info", Kind: "overnight", Title: "Busy overnight",
				Detail: fmt.Sprintf("%.0f%% of its lookups were between midnight and 5 am. That's normal for TVs and smart home devices doing updates, less so for a phone or laptop.", 100*float64(night)/float64(d.Lookups))})
		}
		// Mostly blocked.
		if d.Blocked >= 1000 && float64(d.Blocked) >= 0.5*float64(d.Lookups) {
			out = append(out, Concern{Level: "info", Kind: "mostly-blocked", Title: fmt.Sprintf("%.0f%% of lookups blocked", 100*float64(d.Blocked)/float64(d.Lookups)),
				Detail: "Usually an app or TV retrying ads and tracking. If something on it stopped working, look at its blocked domains."})
		}
	}
	if rep.Compared && d.Usual == 0 && d.Lookups > 0 {
		out = append(out, Concern{Level: "info", Kind: "new-device", Title: "New device", Detail: "First seen " + period + "."})
	} else if d.NewCount >= 5 {
		out = append(out, Concern{Level: "info", Kind: "new-sites", Title: plural(d.NewCount, "new site", "new sites"),
			Detail: "Sites this device hadn't used in the weeks before.", Names: firstN(shareNames(d.New), 5)})
	}
	slices.SortStableFunc(out, func(x, y Concern) int { return concernRank[y.Level] - concernRank[x.Level] })
	return out
}

func busiestDay(days []int64) (idx int, top int64, median float64) {
	var active []int64
	for i, n := range days {
		if n > top {
			idx, top = i, n
		}
		if n > 0 {
			active = append(active, n)
		}
	}
	if len(active) < 3 {
		return idx, top, 0
	}
	slices.Sort(active)
	m := len(active) / 2
	if len(active)%2 == 0 {
		return idx, top, float64(active[m-1]+active[m]) / 2
	}
	return idx, top, float64(active[m])
}

func fmtCount(v float64) string {
	switch {
	case v >= 10000:
		return fmt.Sprintf("%.0fk", math.Round(v/1000))
	case v >= 1000:
		return fmt.Sprintf("%.1fk", v/1000)
	}
	return fmt.Sprintf("%.0f", v)
}

func firstN(s []string, n int) []string { return s[:min(len(s), n)] }

func shareNames(s []Share) []string {
	out := make([]string, len(s))
	for i, x := range s {
		out[i] = x.Name
	}
	return out
}

// ---------- HTTP ----------

func (a *API) reportRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/v1/reports", a.authed(store.PermQueryLog, a.reportsList))
	m.HandleFunc("GET /api/v1/reports/preview", a.authed(store.PermQueryLog, a.reportsPreview))
	m.HandleFunc("GET /api/v1/reports/{id}", a.authed(store.PermQueryLog, a.reportsGet))
	// Deleting and re-running change what every server keeps: admins only,
	// like turning reports on.
	m.HandleFunc("DELETE /api/v1/reports/{id}", a.authed(store.PermUsers, a.reportsDelete))
	m.HandleFunc("POST /api/v1/reports/run", a.authed(store.PermUsers, a.reportsRun))
}

// PeerReports is the cluster RPC that saves or deletes a report on
// another server, so every server keeps the same reports.
const PeerReports = "reports"

type peerReportsReq struct {
	Op     string        `json:"op"` // "save" or "delete"
	ID     string        `json:"id,omitempty"`
	Report *DeviceReport `json:"report,omitempty"`
}

// ReportsPeerHandler answers PeerReports from another server.
func (a *API) ReportsPeerHandler(_ context.Context, body json.RawMessage) (any, error) {
	if a.ReportsDir == "" {
		return nil, errors.New("this server keeps no reports")
	}
	var req peerReportsReq
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, err
	}
	switch req.Op {
	case "save":
		if req.Report == nil || !reportIDRe.MatchString(req.Report.ID) {
			return nil, errors.New("no report to save")
		}
		return nil, a.saveReport(req.Report)
	case "delete":
		return a.deleteReportsLocal(req.ID)
	}
	return nil, fmt.Errorf("unknown op %q", req.Op)
}

// deleteReportsLocal deletes one report ("all": every one) on this server
// and marks it so the loop doesn't make it again; a run makes it again.
// It returns how many were deleted.
func (a *API) deleteReportsLocal(id string) (int, error) {
	ids := []string{id}
	if id == "all" {
		ids = ids[:0]
		for _, s := range a.listReports() {
			ids = append(ids, s.ID)
		}
		// The latest finished periods too, so they aren't made again a
		// minute later.
		loc, _ := a.zone()
		for _, k := range []string{ReportWeekly, ReportMonthly} {
			cur, _ := reportPeriod(k, a.now(), loc)
			from, _ := reportPeriod(k, cur.Add(-time.Hour), loc)
			ids = append(ids, reportID(k, from))
		}
	} else if !reportIDRe.MatchString(id) {
		return 0, errors.New("not a report id")
	}
	if err := os.MkdirAll(a.reportsDir(), 0o700); err != nil {
		return 0, err
	}
	n := 0
	for _, x := range ids {
		if err := os.Remove(filepath.Join(a.reportsDir(), x+".json")); err == nil {
			n++
		} else if !errors.Is(err, os.ErrNotExist) {
			return n, err
		}
		if err := os.WriteFile(filepath.Join(a.reportsDir(), x+".skip"), nil, 0o600); err != nil {
			return n, err
		}
	}
	return n, nil
}

// ServerResult is what one server did with a report change.
type ServerResult struct {
	Server string `json:"server"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
}

// toAllServers runs a report change here and on every other server.
func (a *API) toAllServers(ctx context.Context, req peerReportsReq, local func() error) []ServerResult {
	self := "this server"
	if a.Cluster != nil {
		self = a.Cluster.Name()
	}
	res := ServerResult{Server: self, OK: true}
	if err := local(); err != nil {
		res.OK, res.Error = false, err.Error()
	}
	out := []ServerResult{res}
	if a.Cluster == nil {
		return out
	}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for _, r := range a.Cluster.AskPeers(pctx, PeerReports, req) {
		sr := ServerResult{Server: r.Name, OK: r.Err == nil}
		if r.Err != nil {
			sr.Error = r.Err.Error()
		}
		out = append(out, sr)
	}
	return out
}

// reportsDelete deletes a saved report, or every one ("all"), on every
// server. The automatic run doesn't make a deleted period again; Run
// does.
func (a *API) reportsDelete(w http.ResponseWriter, r *http.Request, p *Principal) {
	id := r.PathValue("id")
	if id != "all" && !reportIDRe.MatchString(id) {
		writeErr(w, http.StatusBadRequest, "not a report id")
		return
	}
	var n int
	servers := a.toAllServers(r.Context(), peerReportsReq{Op: "delete", ID: id}, func() (err error) {
		n, err = a.deleteReportsLocal(id)
		return err
	})
	a.Log.Info("device reports deleted", "report", id, "by", p.Actor())
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n, "servers": servers})
}

// parseReportID turns a report id back into its period.
func parseReportID(id string, loc *time.Location) (kind string, from, to time.Time, ok bool) {
	if !reportIDRe.MatchString(id) {
		return "", time.Time{}, time.Time{}, false
	}
	if strings.HasPrefix(id, "month-") {
		t, err := time.ParseInLocation("2006-01", strings.TrimPrefix(id, "month-"), loc)
		if err != nil {
			return "", time.Time{}, time.Time{}, false
		}
		from, to = reportPeriod(ReportMonthly, t, loc)
		return ReportMonthly, from, to, true
	}
	t, err := time.ParseInLocation("2006-01-02", strings.TrimPrefix(id, "week-"), loc)
	if err != nil || t.Weekday() != time.Monday {
		return "", time.Time{}, time.Time{}, false
	}
	from, to = reportPeriod(ReportWeekly, t, loc)
	return ReportWeekly, from, to, true
}

// reportsRun makes a report again now and saves it on every server: a
// saved one ({"id"}), or the last finished week or month ({"kind"}).
func (a *API) reportsRun(w http.ResponseWriter, r *http.Request, p *Principal) {
	if a.ReportsDir == "" || a.Analytics == nil {
		writeErr(w, http.StatusConflict, "this server keeps no query history to make reports from")
		return
	}
	var in struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	loc, _ := a.zone()
	now := a.now()
	var (
		kind     string
		from, to time.Time
	)
	switch {
	case in.ID != "":
		var ok bool
		if kind, from, to, ok = parseReportID(in.ID, loc); !ok {
			writeErr(w, http.StatusBadRequest, "not a report id")
			return
		}
	case in.Kind == ReportWeekly || in.Kind == ReportMonthly:
		kind = in.Kind
		cur, _ := reportPeriod(kind, now, loc)
		from, to = reportPeriod(kind, cur.Add(-time.Hour), loc)
	default:
		writeErr(w, http.StatusBadRequest, "give a report id, or kind weekly or monthly")
		return
	}
	if to.After(now) {
		writeErr(w, http.StatusBadRequest, "that period hasn't ended yet: look at it with “so far” instead")
		return
	}
	rep, err := a.makeReport(r.Context(), kind, from, to, false)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// History that starts after the period began would make a smaller
	// report than the one saved: keep the saved one.
	if old, err := a.loadReport(rep.ID); err == nil && old.HistorySince > 0 && old.HistorySince <= from.Unix() &&
		(rep.HistorySince == 0 || rep.HistorySince > from.Unix()) {
		writeErr(w, http.StatusConflict, "the history for this period is no longer complete, so the saved report was kept")
		return
	}
	servers := a.toAllServers(r.Context(), peerReportsReq{Op: "save", Report: rep}, func() error { return a.saveReport(rep) })
	a.pruneReports(kind)
	a.Log.Info("device report run by hand", "report", rep.ID, "by", p.Actor(), "devices", len(rep.Devices))
	writeJSON(w, http.StatusOK, map[string]any{"id": rep.ID, "devices": len(rep.Devices), "attention": rep.Attention, "servers": servers})
}

func (a *API) reportsList(w http.ResponseWriter, r *http.Request, p *Principal) {
	cfg := a.Effective().Analytics.Reports
	loc, zone := a.zone()
	now := a.now()
	next := map[string]time.Time{}
	for _, k := range []string{ReportWeekly, ReportMonthly} {
		_, end := reportPeriod(k, now, loc)
		next[k] = end.Add(5 * time.Minute)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"weekly": cfg.Weekly, "monthly": cfg.Monthly, "zone": zone, "next": next,
		"reports": a.listReports(), "history": a.Analytics != nil,
	})
}

func (a *API) reportsGet(w http.ResponseWriter, r *http.Request, p *Principal) {
	rep, err := a.loadReport(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "no such report on this server")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// reportsPreview builds the current period's report so far, without
// saving it.
func (a *API) reportsPreview(w http.ResponseWriter, r *http.Request, p *Principal) {
	kind := r.URL.Query().Get("kind")
	if kind != ReportWeekly && kind != ReportMonthly {
		writeErr(w, http.StatusBadRequest, "kind must be weekly or monthly")
		return
	}
	loc, _ := a.zone()
	from, to := reportPeriod(kind, a.now(), loc)
	end := a.now()
	if to.Before(end) {
		end = to
	}
	if !from.Before(end) {
		end = from.Add(time.Second)
	}
	rep, err := a.makeReport(r.Context(), kind, from, end, true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rep.To = to
	writeJSON(w, http.StatusOK, rep)
}
