package api

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prezmc/dnserv/internal/auth"
	"github.com/prezmc/dnserv/internal/config"
	"github.com/prezmc/dnserv/internal/filter"
	"github.com/prezmc/dnserv/internal/neighbors"
	"github.com/prezmc/dnserv/internal/policy"
	"github.com/prezmc/dnserv/internal/querylog"
	"github.com/prezmc/dnserv/internal/store"
)

// namesCache remembers router-provided device names for a while, so the
// device list doesn't ask the router on every refresh.
type namesCache struct {
	mu sync.Mutex
	m  map[netip.Addr]cachedName
}

type cachedName struct {
	name string
	at   time.Time
}

func (a *API) hostname(ctx context.Context, addr netip.Addr) string {
	if a.LookupName == nil {
		return ""
	}
	a.names.mu.Lock()
	if a.names.m == nil {
		a.names.m = map[netip.Addr]cachedName{}
	}
	c, ok := a.names.m[addr]
	a.names.mu.Unlock()
	if ok && a.now().Sub(c.at) < 10*time.Minute {
		return c.name
	}
	name := a.LookupName(ctx, addr)
	a.names.mu.Lock()
	a.names.m[addr] = cachedName{name: name, at: a.now()}
	a.names.mu.Unlock()
	return name
}

// deviceView merges a named device with what the query log has seen.
type deviceView struct {
	ID        string   `json:"id,omitempty"` // empty for devices seen but not named
	Name      string   `json:"name"`
	Hostname  string   `json:"hostname,omitempty"` // from the router
	Addrs     []string `json:"addrs"`
	ClientIDs []string `json:"client_ids,omitempty"`
	// SeenAddrs are other addresses the device asked from with its
	// encrypted-DNS ID, recently.
	SeenAddrs []string `json:"seen_addrs,omitempty"`
	// MACs are a named device's saved hardware addresses; MAC is the
	// hardware address seen at its address now (when devices are told
	// apart by hardware address), and Private says the device made it
	// up for this network, as phones do.
	MACs      []string  `json:"macs,omitempty"`
	MAC       string    `json:"mac,omitempty"`
	Private   bool      `json:"private_mac,omitempty"`
	Group     string    `json:"group,omitempty"`
	Queries   int64     `json:"queries"`
	Blocked   int64     `json:"blocked"`
	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
}

func (a *API) listDevices(w http.ResponseWriter, r *http.Request, p *Principal) {
	st := a.Store.State()
	byAddr := map[string]*deviceView{}
	byID := map[string]*deviceView{}
	out := []*deviceView{}
	byMAC := map[string]*deviceView{}
	macs := a.macsOn()
	for _, d := range st.Devices {
		v := &deviceView{ID: d.ID, Name: d.Name, Addrs: slices.Clone(d.Addrs), ClientIDs: slices.Clone(d.ClientIDs), MACs: slices.Clone(d.MACs), Group: d.Group}
		if v.Addrs == nil {
			v.Addrs = []string{}
		}
		out = append(out, v)
		for _, ad := range d.Addrs {
			byAddr[ad] = v
		}
		for _, id := range d.ClientIDs {
			byID[id] = v
		}
		for _, m := range d.MACs {
			byMAC[m] = v
		}
	}
	if a.QueryLog != nil {
		for _, c := range a.QueryLog.Clients() {
			key := c.Addr.String()
			var v *deviceView
			ok := false
			mac := ""
			if macs {
				mac, _ = a.Neighbors.MAC(c.Addr)
			}
			if mac != "" {
				// The hardware address decides: a named device's old
				// address may belong to another device now.
				switch v, ok = byMAC[mac]; {
				case ok && v.ID == "":
					// Unnamed: one entry per hardware address, however
					// many IP addresses it used.
					if !slices.Contains(v.Addrs, key) {
						v.Addrs = append(v.Addrs, key)
					}
				case ok:
					if !slices.Contains(v.Addrs, key) && !slices.Contains(v.SeenAddrs, key) {
						v.SeenAddrs = append(v.SeenAddrs, key)
					}
				default:
					if v, ok = byAddr[key]; !ok || len(v.MACs) > 0 {
						// Not named, or the address of a named device
						// with other hardware addresses.
						v, ok = &deviceView{Addrs: []string{key}}, true
						byMAC[mac] = v
						out = append(out, v)
					}
				}
				if v.MAC == "" {
					v.MAC, v.Private = mac, neighbors.Private(mac)
				}
			} else {
				v, ok = byAddr[key]
			}
			if !ok && c.ClientID != "" {
				// An address a device with an encrypted-DNS ID asked
				// from: count it with the device, and list the address.
				if v, ok = byID[c.ClientID]; ok {
					v.SeenAddrs = append(v.SeenAddrs, key)
				}
			}
			if !ok {
				v = &deviceView{Addrs: []string{key}}
				byAddr[key] = v
				out = append(out, v)
			}
			v.Queries += c.Queries
			v.Blocked += c.Blocked
			if v.FirstSeen.IsZero() || c.FirstSeen.Before(v.FirstSeen) {
				v.FirstSeen = c.FirstSeen
			}
			if c.LastSeen.After(v.LastSeen) {
				v.LastSeen = c.LastSeen
			}
		}
	}
	if macs {
		for _, v := range out {
			if v.MAC != "" || v.ID == "" {
				continue
			}
			for _, ad := range append(slices.Clone(v.Addrs), v.SeenAddrs...) {
				if ip, err := netip.ParseAddr(ad); err == nil {
					if m, ok := a.Neighbors.MAC(ip); ok && (len(v.MACs) == 0 || slices.Contains(v.MACs, m)) {
						v.MAC, v.Private = m, neighbors.Private(m)
						break
					}
				}
			}
		}
	}
	// Router names, looked up in parallel with a short deadline.
	ctx, cancel := context.WithTimeout(r.Context(), 1500*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	for _, v := range out {
		at := v.Addrs
		if len(at) == 0 {
			at = v.SeenAddrs
		}
		if len(at) == 0 {
			continue
		}
		if ip, err := netip.ParseAddr(at[0]); err == nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				v.Hostname = a.hostname(ctx, ip)
			}()
		}
	}
	wg.Wait()
	slices.SortFunc(out, func(x, y *deviceView) int {
		if c := y.LastSeen.Compare(x.LastSeen); c != 0 {
			return c
		}
		return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name))
	})
	writeJSON(w, http.StatusOK, out)
}

func (a *API) saveDevice(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct {
		Name      string
		Addrs     []string
		ClientIDs *[]string `json:"client_ids"` // nil keeps the current ones
		MACs      *[]string `json:"macs"`       // nil keeps the current ones
		Group     *string   // nil keeps the current group
	}
	if !readJSON(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	status := http.StatusOK
	group := ""
	var ids, macs []string
	if id == "" {
		id, status = auth.RandomID(9), http.StatusCreated
	} else if old, ok := a.Store.State().Devices[id]; !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	} else {
		group, ids, macs = old.Group, slices.Clone(old.ClientIDs), slices.Clone(old.MACs)
	}
	if req.Group != nil {
		group = *req.Group
	}
	if req.ClientIDs != nil {
		ids = *req.ClientIDs
	}
	if req.MACs != nil {
		macs = *req.MACs
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpDeviceSave, p.Actor(), store.Device{ID: id, Name: req.Name, Addrs: req.Addrs, ClientIDs: ids, MACs: macs, Group: group})); !ok {
		return
	}
	writeJSON(w, status, a.Store.State().Devices[id])
}

func (a *API) deleteDevice(w http.ResponseWriter, r *http.Request, p *Principal) {
	if _, ok := a.apply(w, store.NewCommand(store.OpDeviceDelete, p.Actor(), store.IDOnly{ID: r.PathValue("id")})); !ok {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// queries lists recent queries. client may be an IP or a device id.
func (a *API) queries(w http.ResponseWriter, r *http.Request, p *Principal) {
	if a.QueryLog == nil {
		writeJSON(w, http.StatusOK, map[string]any{"queries": []any{}})
		return
	}
	q := r.URL.Query()
	f := querylog.Filter{Search: q.Get("search"), Result: q.Get("result")}
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	f.Before, _ = strconv.ParseUint(q.Get("before"), 10, 64)
	st := a.Store.State()
	if c := q.Get("client"); c != "" {
		mac := ""
		if m := neighbors.NormalizeMAC(c); m != "" && !strings.Contains(c, ".") {
			mac = m
			if d := a.deviceByMAC(st, m); d != nil {
				c = d.ID
			}
		}
		if d, ok := st.Devices[c]; ok {
			for _, ad := range d.Addrs {
				if ip, err := netip.ParseAddr(ad); err == nil {
					f.Clients = append(f.Clients, ip)
				}
			}
			// The addresses it has now, wherever DHCP put it.
			if a.macsOn() {
				for _, ip := range a.Neighbors.IPsOf(d.MACs) {
					if !slices.Contains(f.Clients, ip) {
						f.Clients = append(f.Clients, ip)
					}
				}
			}
			f.ClientIDs = d.ClientIDs
		} else if mac != "" {
			// An unnamed device: the addresses it has now.
			if a.Neighbors != nil {
				f.Clients = a.Neighbors.IPsOf([]string{mac})
			}
		} else if ip, err := netip.ParseAddr(c); err == nil {
			f.Clients = []netip.Addr{ip.Unmap()}
		} else {
			writeErr(w, http.StatusBadRequest, "client must be an IP address, hardware address or device id")
			return
		}
		if len(f.Clients) == 0 && len(f.ClientIDs) == 0 {
			f.ClientIDs = []string{"\x00none"} // matches nothing
		}
	}
	entries := a.QueryLog.Query(f)
	// Name each client once for the UI.
	names := map[string]string{}
	for _, e := range entries {
		k := e.Client.String()
		if _, ok := names[k]; !ok {
			if d := a.deviceFor(st, k); d != nil {
				names[k] = d.Name
			} else {
				names[k] = ""
			}
		}
		// A device's encrypted-DNS ID names it under "#id".
		if e.ClientID != "" {
			if _, ok := names["#"+e.ClientID]; !ok {
				names["#"+e.ClientID] = ""
				if d := st.DeviceByClientID(e.ClientID); d != nil {
					names["#"+e.ClientID] = d.Name
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"queries": entries, "device_names": names, "held": a.QueryLog.Len(), "capacity": a.QueryLog.Cap()})
}

// checkDomain says whether a name would be blocked, and why.
func (a *API) checkDomain(w http.ResponseWriter, r *http.Request, p *Principal) {
	name := filter.Normalize(strings.TrimSpace(r.URL.Query().Get("name")))
	if rules, ok, _ := filter.ParseLine(name); name == "" || !ok || len(rules) != 1 || rules[0].Domain != name {
		writeErr(w, http.StatusBadRequest, "not a valid domain")
		return
	}
	out := map[string]any{"name": name, "blocked": false, "allowed": false}
	if a.CheckDomain != nil {
		m := a.CheckDomain(name)
		out["blocked"], out["allowed"] = m.Blocked, m.Allowed
		if m.Blocked || m.Allowed {
			out["rule"], out["list"] = m.Rule.Text(), m.Source
			out["custom"] = m.Source == "Custom rules"
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// groupView adds what's happening now to a group.
type groupView struct {
	store.Group
	Devices []string `json:"devices"` // device ids
	Active  []string `json:"active"`  // schedules running now
	// Targeted are household custom rules with $client naming the group.
	Targeted []string `json:"targeted"`
}

// listChoice is a list a group can pick, from the filtering settings.
type listChoice struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Enabled   bool   `json:"enabled"` // on for the household
	Allowlist bool   `json:"allowlist,omitempty"`
}

func (a *API) listChoices() []listChoice {
	fl := a.Effective().Filtering
	out := []listChoice{}
	for _, l := range fl.Lists {
		out = append(out, listChoice{l.Name, l.URL, l.Enabled, false})
	}
	for _, l := range fl.Allowlists {
		out = append(out, listChoice{l.Name, l.URL, l.Enabled, true})
	}
	return out
}

// targetedRules maps a lowercased group name to the custom rules whose
// $client names it.
func targetedRules(rules []string) map[string][]string {
	out := map[string][]string{}
	for _, r := range rules {
		if _, clients, has, err := filter.ClientTargets(r); has && err == nil {
			for _, c := range clients {
				k := strings.ToLower(c)
				out[k] = append(out[k], r)
			}
		}
	}
	return out
}

// zone is the time zone schedules (groups and backups) run in, and its
// name for people.
func (a *API) zone() (*time.Location, string) {
	loc, err := a.Effective().Location()
	if err != nil {
		loc = time.UTC
	}
	name := loc.String()
	if name == "Local" {
		name = a.now().In(loc).Format("MST") // the container's TZ, usually UTC
	}
	return loc, name
}

func (a *API) listGroups(w http.ResponseWriter, r *http.Request, p *Principal) {
	st := a.Store.State()
	loc, zone := a.zone()
	now := a.now().In(loc)
	rules := a.Effective().Filtering.Rules
	set := policy.BuildWith(st, rules)
	targeted := targetedRules(rules)
	out := []groupView{}
	for _, g := range st.Groups {
		v := groupView{Group: g.Shared(), Devices: []string{}, Active: []string{}, Targeted: targeted[strings.ToLower(g.Name)]}
		if v.Targeted == nil {
			v.Targeted = []string{}
		}
		for _, d := range st.Devices {
			if d.Group == g.ID {
				v.Devices = append(v.Devices, d.ID)
			}
		}
		slices.Sort(v.Devices)
		if cg := set.Group(g.ID); cg != nil {
			v.Active = append(v.Active, cg.Active(now)...)
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(x, y groupView) int { return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name)) })
	res := map[string]any{"groups": out, "time_zone": zone, "now": now.Format("Mon 15:04")}
	if p.Can(store.PermDevices) {
		res["lists"] = a.listChoices() // to pick from when editing a group
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *API) saveGroup(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct {
		store.Group
		Devices *[]string // device ids to put in this group (nil leaves them)
		// AddLists are lists (from a category bundle) the group picks
		// that aren't in the filtering settings yet: they are added there,
		// switched off for the household. Needs lists.manage.
		AddLists []config.ListConfig `json:"add_lists"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	g := req.Group.Shared()
	id := r.PathValue("id")
	status := http.StatusOK
	st := a.Store.State()
	if id == "" {
		id, status = auth.RandomID(9), http.StatusCreated
	} else if _, ok := st.Groups[id]; !ok {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	g.ID = id
	check := func(where string, lines []string) bool {
		for _, l := range lines {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "!") {
				continue
			}
			if _, ok, _ := filter.ParseLine(l); !ok {
				writeErr(w, http.StatusBadRequest, where+": "+strconv.Quote(l)+" is not a rule DNServ understands")
				return false
			}
		}
		return true
	}
	if !check("rules", g.Rules) {
		return
	}
	var err error
	if g.Services, err = serviceIDs(g.Services); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if g.ListMode != "" && g.ListMode != "choose" {
		writeErr(w, http.StatusBadRequest, `list_mode must be "" or "choose"`)
		return
	}
	if g.HouseholdRules != "" && g.HouseholdRules != "off" {
		writeErr(w, http.StatusBadRequest, `household_rules must be "" or "off"`)
		return
	}
	var addLists []config.ListConfig
	if g.ListMode == "choose" {
		known := map[string]bool{}
		for _, l := range a.listChoices() {
			known[l.URL] = true
		}
		for _, l := range req.AddLists {
			l.URL = strings.TrimSpace(l.URL)
			if l.URL != "" && !known[l.URL] && !isWebURL(l.URL) {
				writeErr(w, http.StatusBadRequest, "list "+strconv.Quote(l.URL)+": use an http:// or https:// address")
				return
			}
			if l.URL != "" && !known[l.URL] {
				known[l.URL] = true
				addLists = append(addLists, config.ListConfig{Name: strings.TrimSpace(l.Name), URL: l.URL})
			}
		}
		if len(addLists) > 0 && !p.Can(store.PermLists) {
			writeErr(w, http.StatusForbidden, "adding lists needs permission to manage blocklists")
			return
		}
		lists := []string{}
		for _, u := range g.Lists {
			u = strings.TrimSpace(u)
			if u == "" || slices.Contains(lists, u) {
				continue
			}
			if !known[u] {
				writeErr(w, http.StatusBadRequest, "unknown list "+strconv.Quote(u)+": add it under Settings, Filtering first")
				return
			}
			lists = append(lists, u)
		}
		g.Lists = lists
	} else {
		g.Lists = nil
	}
	if g.SafeSearch != "" && g.SafeSearch != "on" && g.SafeSearch != "off" {
		writeErr(w, http.StatusBadRequest, `safe_search must be "", "on" or "off"`)
		return
	}
	for i, sc := range g.Schedules {
		if !check(sc.Name, sc.Rules) {
			return
		}
		if g.Schedules[i].Services, err = serviceIDs(sc.Services); err != nil {
			writeErr(w, http.StatusBadRequest, sc.Name+": "+err.Error())
			return
		}
	}
	if req.Devices != nil {
		for _, d := range *req.Devices {
			if st.Devices[d] == nil {
				writeErr(w, http.StatusBadRequest, "unknown device "+strconv.Quote(d))
				return
			}
		}
	}
	// Managing devices doesn't on its own let someone loosen a group's
	// filtering: changing which lists it uses or its own rules needs the
	// same permission as changing the household's.
	var was store.Group
	if old := st.Groups[id]; old != nil {
		was = old.Shared()
	}
	if (g.ListMode != was.ListMode || !slices.Equal(g.Lists, was.Lists)) && !p.Can(store.PermLists) {
		writeErr(w, http.StatusForbidden, "changing which blocklists a group uses needs permission to manage blocklists")
		return
	}
	if (g.HouseholdRules != was.HouseholdRules || !sameRules(g.Rules, was.Rules) || !sameAllowRules(g.Schedules, was.Schedules)) && !p.Can(store.PermRules) {
		writeErr(w, http.StatusForbidden, "changing a group's rules needs permission to edit custom rules")
		return
	}
	if len(addLists) > 0 {
		cur := slices.Clone(a.Effective().Filtering.Lists)
		cur = append(cur, addLists...)
		if _, ok := a.apply(w, store.NewCommand(store.OpSettingsUpdate, p.Actor(), store.Settings{Lists: &cur})); !ok {
			return
		}
	}
	if _, ok := a.apply(w, store.NewCommand(store.OpGroupSave, p.Actor(), g)); !ok {
		return
	}
	if req.Devices != nil {
		// Move devices in and out. Each move is its own audited change.
		st = a.Store.State()
		want := map[string]bool{}
		for _, d := range *req.Devices {
			want[d] = true
		}
		for _, d := range st.Devices {
			target := d.Group
			if want[d.ID] {
				target = id
			} else if d.Group == id {
				target = ""
			}
			if target == d.Group {
				continue
			}
			nd := *d
			nd.Group = target
			if _, ok := a.apply(w, store.NewCommand(store.OpDeviceSave, p.Actor(), nd)); !ok {
				return
			}
		}
	}
	writeJSON(w, status, a.Store.State().Groups[id])
}

func (a *API) deleteGroup(w http.ResponseWriter, r *http.Request, p *Principal) {
	if _, ok := a.apply(w, store.NewCommand(store.OpGroupDelete, p.Actor(), store.IDOnly{ID: r.PathValue("id")})); !ok {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// serviceIDs checks ids against the service catalog and drops duplicates.
func serviceIDs(ids []string) ([]string, error) {
	out := []string{}
	for _, id := range ids {
		if _, ok := filter.ServiceByID(id); !ok {
			return nil, fmt.Errorf("unknown service %q", id)
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

// sameRules compares two rule lists, ignoring blank lines, comments,
// spacing and order.
func sameRules(a, b []string) bool {
	return slices.Equal(ruleSet(a, false), ruleSet(b, false))
}

// sameAllowRules compares the allow rules (@@) in two sets of schedules:
// schedules otherwise only add blocking.
func sameAllowRules(a, b []store.Schedule) bool {
	var x, y []string
	for _, s := range a {
		x = append(x, s.Rules...)
	}
	for _, s := range b {
		y = append(y, s.Rules...)
	}
	return slices.Equal(ruleSet(x, true), ruleSet(y, true))
}

func ruleSet(lines []string, allowOnly bool) []string {
	out := []string{}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "!") || (allowOnly && !strings.HasPrefix(l, "@@")) {
			continue
		}
		out = append(out, l)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
