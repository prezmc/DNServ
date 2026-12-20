package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prezmc/dnserv/internal/adguard"
	"github.com/prezmc/dnserv/internal/auth"
	"github.com/prezmc/dnserv/internal/config"
	"github.com/prezmc/dnserv/internal/filter"
	"github.com/prezmc/dnserv/internal/pihole"
	"github.com/prezmc/dnserv/internal/store"
)

// imports holds what was read from AdGuard Home or Pi-hole between the
// preview and the import, so the password is used once and never kept.
type imports struct {
	run sync.Mutex // held while an import is saved
	mu  sync.Mutex
	m   map[string]*pendingImport
}

type pendingImport struct {
	user string
	snap *adguard.Snapshot
	at   time.Time
}

const importTTL = 30 * time.Minute

func (a *API) importRoutes(m *http.ServeMux) {
	// Admin only: an import touches every part of the settings.
	m.HandleFunc("POST /api/v1/import/adguard/preview", a.authed(store.PermUsers, a.adguardPreview))
	m.HandleFunc("POST /api/v1/import/adguard/apply", a.authed(store.PermUsers, a.importApply))
	m.HandleFunc("POST /api/v1/import/pihole/preview", a.authed(store.PermUsers, a.piholePreview))
	m.HandleFunc("POST /api/v1/import/pihole/teleporter", a.authed(store.PermUsers, a.teleporterPreview))
	m.HandleFunc("POST /api/v1/import/pihole/apply", a.authed(store.PermUsers, a.importApply))
}

// teleporterPreview reads an uploaded Pi-hole Teleporter file. The file
// is read in memory, never run, and not kept: only what's needed for the
// import is held until it's applied or expires.
func (a *API) teleporterPreview(w http.ResponseWriter, r *http.Request, p *Principal) {
	r.Body = http.MaxBytesReader(w, r.Body, pihole.MaxTeleporter+1<<20)
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("upload a Teleporter file (up to %d MB)", pihole.MaxTeleporter>>20))
		return
	}
	defer r.MultipartForm.RemoveAll()
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "choose a Teleporter file")
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, pihole.MaxTeleporter+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "couldn't read the uploaded file")
		return
	}
	snap, err := pihole.ReadTeleporter(data, hdr.Filename)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.keepImport(w, p, snap)
}

// fetchAdGuard and fetchPihole can be replaced in tests.
var (
	fetchAdGuard = adguard.Fetch
	fetchPihole  = pihole.Fetch
)

func (a *API) piholePreview(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct {
		URL      string
		Password string
		TOTP     string
		Insecure bool
	}
	if !readJSON(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	snap, err := fetchPihole(ctx, pihole.Conn{URL: req.URL, Password: req.Password, TOTP: req.TOTP, Insecure: req.Insecure})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	a.keepImport(w, p, snap)
}

func (a *API) adguardPreview(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct {
		URL      string
		Username string
		Password string
		Insecure bool
	}
	if !readJSON(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	snap, err := fetchAdGuard(ctx, adguard.Conn{URL: req.URL, Username: req.Username, Password: req.Password, Insecure: req.Insecure})
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	a.keepImport(w, p, snap)
}

// keepImport holds what was read until the import, and answers with the
// plan.
func (a *API) keepImport(w http.ResponseWriter, p *Principal, snap *adguard.Snapshot) {
	id := auth.RandomID(12)
	a.imp.mu.Lock()
	if a.imp.m == nil {
		a.imp.m = map[string]*pendingImport{}
	}
	for k, v := range a.imp.m {
		if a.now().Sub(v.at) > importTTL || v.user == p.User.ID {
			delete(a.imp.m, k)
		}
	}
	a.imp.m[id] = &pendingImport{user: p.User.ID, snap: snap, at: a.now()}
	a.imp.mu.Unlock()
	a.Log.Info("read settings for import", "from", snap.Name(), "source", snap.Source, "version", snap.Version, "by", p.Actor())
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "plan": adguard.Build(snap, a.Store.State(), a.Effective(), nil)})
}

// importResult counts what an import changed.
type importResult struct {
	Lists      int    `json:"lists"`
	Allowlists int    `json:"allowlists"`
	Rules      int    `json:"rules"`
	Records    int    `json:"records"`
	Devices    int    `json:"devices"`
	Groups     int    `json:"groups"`
	Settings   int    `json:"settings"` // upstream, router, blocking, access
	Summary    string `json:"summary"`
	// Undo is the settings history version from just before the import.
	Undo uint64 `json:"undo,omitempty"`
}

// maxImportChanges keeps an import's versions, plus the one before it,
// inside settings history.
const maxImportChanges = store.MaxVersions - 2

// maxImportRules bounds the custom rules one import adds. Every settings
// version keeps a copy of the rules, so a huge pile would bloat the state
// on every server.
const maxImportRules = 10000

// undoVersion is the settings history version that matches the
// configuration now, which an import can be undone to: the newest one, or
// the "before the first change" one history makes when it's empty.
func undoVersion(st *store.State) uint64 {
	if len(st.ConfigVersions) == 0 {
		return st.ConfigSeq + 1
	}
	v := st.ConfigVersions[len(st.ConfigVersions)-1]
	x, _ := json.Marshal(v.Config)
	y, _ := json.Marshal(st.ConfigSnapshot())
	if string(x) != string(y) {
		return 0
	}
	return v.ID
}

func (a *API) importApply(w http.ResponseWriter, r *http.Request, p *Principal) {
	var req struct {
		ID       string
		Sections []string
		Exclude  []string // item ids left out
	}
	if !readJSON(w, r, &req) {
		return
	}
	// One import at a time, so two can't interleave their changes.
	a.imp.run.Lock()
	defer a.imp.run.Unlock()
	a.imp.mu.Lock()
	pi := a.imp.m[req.ID]
	if pi != nil && (pi.user != p.User.ID || a.now().Sub(pi.at) > importTTL) {
		pi = nil
	}
	a.imp.mu.Unlock()
	if pi == nil {
		writeErr(w, http.StatusGone, "this preview has expired; read the settings again")
		return
	}
	sel := map[string]bool{}
	for _, s := range req.Sections {
		sel[s] = true
	}
	ex := map[string]bool{}
	for _, id := range req.Exclude {
		ex[id] = true
	}
	// Plan again against the state now, so nothing is added twice.
	plan := adguard.Build(pi.snap, a.Store.State(), a.Effective(), ex)
	patch := plan.Patch(sel)
	if patch.Rules != nil {
		if added := len(*patch.Rules) - len(a.Effective().Filtering.Rules); added > maxImportRules {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("nothing was imported: that's %d new custom rules, more than %d. Rules in those numbers belong in a blocklist: untick Custom rules, or leave some out", added, maxImportRules))
			return
		}
		// The same check as saving rules by hand, so rules already there
		// for some devices ($client=) don't stop an import.
		for _, rule := range *patch.Rules {
			body := rule
			if rest, _, has, err := filter.ClientTargets(rule); has {
				if err != nil {
					writeErr(w, http.StatusBadRequest, fmt.Sprintf("nothing was imported: rule %q: %v", rule, err))
					return
				}
				body = rest
			}
			if _, ok, _ := filter.ParseLine(body); !ok {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("nothing was imported: rule %q isn't supported", rule))
				return
			}
		}
	}
	if patch.Records != nil {
		recs, err := config.NormalizeRecords(*patch.Records)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		patch.Records = &recs
	}
	next := a.Store.State().Settings
	next.Merge(patch)
	if err := next.Overlay(a.Base).Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	var res importResult
	count := func(key string) int {
		if !sel[key] {
			return 0
		}
		if s := plan.Section(key); s != nil {
			return len(s.Items)
		}
		return 0
	}
	res.Lists, res.Allowlists, res.Rules, res.Records = count(adguard.KeyLists), count(adguard.KeyAllowlists), count(adguard.KeyRules), count(adguard.KeyRecords)
	res.Settings = count(adguard.KeyUpstream) + count(adguard.KeyLocalDNS) + count(adguard.KeyBlocking) + count(adguard.KeyAccess)
	partial := func(err error) {
		a.writeStoreErr(w, fmt.Errorf("%w (part of the import was saved; running it again adds only what's missing)", err))
	}

	// Lists a group chooses must be in the filtering settings once the
	// import is done (a list left out is dropped from the group).
	known := map[string]bool{}
	eff := next.Overlay(a.Base)
	for _, l := range append(slices.Clone(eff.Filtering.Lists), eff.Filtering.Allowlists...) {
		known[l.URL] = true
	}

	// Work out every change first, then try them all on a copy of the
	// state, so nothing is saved unless all of it can be.
	var cmds []store.Command
	if up, nw, lists, rules := patch.Touches(); up || nw || lists || rules {
		cmds = append(cmds, store.NewCommand(store.OpSettingsUpdate, p.Actor(), patch))
	}
	groupIDs := make([]string, len(plan.Groups))
	if sel[adguard.KeyGroups] {
		for i, g := range plan.Groups {
			for _, rule := range g.Rules {
				if _, ok, _ := filter.ParseLine(rule); !ok {
					writeErr(w, http.StatusBadRequest, fmt.Sprintf("nothing was imported: group %s: rule %q isn't supported", g.Name, rule))
					return
				}
			}
			id := auth.RandomID(9)
			ng := store.Group{ID: id, Name: g.Name, SkipBlocklists: g.SkipBlocklists, Rules: g.Rules, ListMode: g.ListMode, HouseholdRules: g.HouseholdRules}
			if g.ListMode == "choose" {
				ng.Lists = []string{}
				for _, u := range g.Lists {
					if known[u] {
						ng.Lists = append(ng.Lists, u)
					}
				}
			}
			cmds = append(cmds, store.NewCommand(store.OpGroupSave, p.Actor(), ng))
			groupIDs[i] = id
			res.Groups++
		}
	}
	st := a.Store.State()
	for _, d := range plan.Devices {
		group := ""
		if d.Group >= 0 {
			group = groupIDs[d.Group]
		}
		if d.Existing != "" {
			old := st.Devices[d.Existing]
			if group == "" || old == nil || old.Group != "" {
				continue
			}
			nd := *old
			nd.Group = group
			cmds = append(cmds, store.NewCommand(store.OpDeviceSave, p.Actor(), nd))
			continue
		}
		// A device with its own group is created with the group even if
		// device names weren't chosen.
		if !sel[adguard.KeyDevices] && group == "" {
			continue
		}
		cmds = append(cmds, store.NewCommand(store.OpDeviceSave, p.Actor(), store.Device{ID: auth.RandomID(9), Name: d.Name, Addrs: d.Addrs, ClientIDs: d.ClientIDs, Group: group}))
		res.Devices++
	}
	// Each change is a version in settings history; keep the version from
	// before the import there, so it can be undone in one step.
	if len(cmds) > maxImportChanges {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("this import makes %d changes, but settings history can undo at most %d at once. Untick some devices or groups, import, then run the import again for the rest", len(cmds), maxImportChanges))
		return
	}
	if err := store.Check(st, cmds); err != nil {
		writeErr(w, http.StatusBadRequest, "nothing was imported: "+err.Error())
		return
	}
	undo := undoVersion(st)
	for _, c := range cmds {
		if _, err := a.Store.Apply(c); err != nil {
			partial(err)
			return
		}
	}
	if len(cmds) > 0 && undo != 0 && a.Store.State().VersionByID(undo) != nil {
		res.Undo = undo
	}
	res.Summary = importSummary(res)
	a.imp.mu.Lock()
	delete(a.imp.m, req.ID)
	a.imp.mu.Unlock()
	a.Log.Info("imported settings", "from", pi.snap.Name(), "source", pi.snap.Source, "by", p.Actor(),
		"lists", res.Lists+res.Allowlists, "rules", res.Rules, "records", res.Records, "devices", res.Devices, "groups", res.Groups)
	writeJSON(w, http.StatusOK, res)
}

// importSummary is a person-readable line about an import, for the UI.
func importSummary(r importResult) string {
	var parts []string
	add := func(n int, one, many string) {
		if n == 1 {
			parts = append(parts, "1 "+one)
		} else if n > 1 {
			parts = append(parts, fmt.Sprintf("%d %s", n, many))
		}
	}
	add(r.Lists+r.Allowlists, "list", "lists")
	add(r.Rules, "rule", "rules")
	add(r.Records, "local name", "local names")
	add(r.Devices, "device", "devices")
	add(r.Groups, "group", "groups")
	add(r.Settings, "setting", "settings")
	return strings.Join(parts, ", ")
}
