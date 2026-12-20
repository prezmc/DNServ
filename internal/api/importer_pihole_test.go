package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/prezmc/dnserv/internal/adguard"
	"github.com/prezmc/dnserv/internal/pihole"
	"github.com/prezmc/dnserv/internal/store"
)

func sp(s string) *string { return &s }

func piholeRaw() *pihole.Raw {
	r := &pihole.Raw{
		Source: "http://192.168.1.3", Version: "v6.1.4",
		Lists: []pihole.List{
			{Address: "https://example.com/ads.txt", Groups: []int{0}, Enabled: true, Type: "block"},
			{Address: "https://example.com/adult.txt", Comment: sp("Adult"), Groups: []int{2}, Enabled: true, Type: "block"},
		},
		Domains: []pihole.Domain{
			{Domain: "ads.example.com", Type: "deny", Kind: "exact", Groups: []int{0}, Enabled: true},
			{Domain: "games.example", Type: "deny", Kind: "exact", Groups: []int{2}, Enabled: true},
		},
		Groups:  []pihole.Group{{ID: 0, Name: "Default", Enabled: true}, {ID: 2, Name: "Kids", Enabled: true}},
		Clients: []pihole.Client{{Client: "192.168.1.20", Comment: sp("Kids iPad"), Groups: []int{2}}, {Client: "192.168.1.30", Comment: sp("NAS"), Groups: []int{0}}},
	}
	r.Config.DNS.Hosts = []string{"192.168.1.1 router.lan"}
	r.Config.DNS.Upstreams = []string{"127.0.0.1#5335"}
	return r
}

func configJSON(t *testing.T, st *store.State) string {
	t.Helper()
	b, _ := json.Marshal(st.ConfigSnapshot())
	return string(b)
}

func TestPiholeImport(t *testing.T) {
	raw := piholeRaw()
	var got pihole.Conn
	old := fetchPihole
	fetchPihole = func(_ context.Context, c pihole.Conn) (*adguard.Snapshot, error) {
		got = c
		return pihole.Convert(raw), nil
	}
	t.Cleanup(func() { fetchPihole = old })

	e := newEnv(t)
	admin, _ := e.setupAdmin()
	// A rule for one device already there mustn't block the import.
	admin.want(200, "PATCH", "/api/v1/settings", map[string]any{"rules": []string{"||homework.example^$client=192.168.1.9"}}, nil)
	before := configJSON(t, e.api.Store.State())
	var prev struct {
		ID   string
		Plan adguard.Plan
	}
	admin.want(200, "POST", "/api/v1/import/pihole/preview", map[string]any{"url": "192.168.1.3", "password": "pw", "totp": "123456"}, &prev)
	if got.Password != "pw" || got.TOTP != "123456" || prev.Plan.Product != "Pi-hole" {
		t.Fatalf("preview conn %+v plan %+v", got, prev.Plan)
	}
	if up := prev.Plan.Section(adguard.KeyUpstream); up != nil && len(up.Items) != 0 {
		t.Errorf("a loopback Unbound upstream would be imported: %+v", up.Items)
	}

	var res importResult
	admin.want(200, "POST", "/api/v1/import/pihole/apply", map[string]any{
		"id": prev.ID, "sections": []string{"lists", "rules", "records", "devices", "groups"},
	}, &res)
	if res.Lists != 2 || res.Rules != 1 || res.Records != 1 || res.Devices != 2 || res.Groups != 1 || res.Undo == 0 {
		t.Fatalf("result %+v", res)
	}
	st := e.api.Store.State()
	eff := e.api.Effective()
	var adult bool
	for _, l := range eff.Filtering.Lists {
		if l.URL == "https://example.com/adult.txt" {
			adult = !l.Enabled
		}
	}
	if !adult {
		t.Errorf("the Kids-only list should be imported turned off: %+v", eff.Filtering.Lists)
	}
	var kids *store.Group
	for _, g := range st.Groups {
		kids = g
	}
	if kids == nil || kids.Name != "Kids" || kids.ListMode != "choose" || len(kids.Lists) != 1 || kids.HouseholdRules != "off" || len(kids.Rules) != 1 {
		t.Fatalf("group %+v", kids)
	}
	for _, d := range st.Devices {
		if (d.Name == "Kids iPad") != (d.Group == kids.ID) {
			t.Errorf("device %+v", d)
		}
	}

	// One step undoes the whole import.
	admin.want(204, "POST", fmt.Sprintf("/api/v1/config/versions/%d/restore", res.Undo), map[string]any{}, nil)
	if after := configJSON(t, e.api.Store.State()); after != before {
		t.Errorf("undo didn't restore the settings:\nbefore %s\nafter  %s", before, after)
	}
}

func TestPiholeImportTooBigChangesNothing(t *testing.T) {
	raw := piholeRaw()
	for i := range 60 {
		raw.Clients = append(raw.Clients, pihole.Client{Client: fmt.Sprintf("192.168.2.%d", i+1), Comment: sp(fmt.Sprintf("Phone %d", i)), Groups: []int{0}})
	}
	old := fetchPihole
	fetchPihole = func(context.Context, pihole.Conn) (*adguard.Snapshot, error) { return pihole.Convert(raw), nil }
	t.Cleanup(func() { fetchPihole = old })

	e := newEnv(t)
	admin, _ := e.setupAdmin()
	var prev struct{ ID string }
	admin.want(200, "POST", "/api/v1/import/pihole/preview", map[string]any{"url": "x", "password": "pw"}, &prev)
	v := e.api.Store.State().Version
	admin.want(400, "POST", "/api/v1/import/pihole/apply", map[string]any{"id": prev.ID, "sections": []string{"lists", "rules", "devices", "groups"}}, nil)
	if e.api.Store.State().Version != v {
		t.Error("a refused import still changed something")
	}
}

func TestPiholeImportAdminOnly(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin()
	admin.want(201, "POST", "/api/v1/users", map[string]any{"username": "pat", "password": pw, "role": "power", "perms": []string{"rules.edit", "lists.manage"}}, nil)
	p := e.client()
	var login struct{ Stage string }
	p.want(200, "POST", "/api/v1/auth/login", map[string]string{"username": "pat", "password": pw}, &login)
	var begin struct{ Secret string }
	p.want(200, "POST", "/api/v1/auth/totp/begin", map[string]string{}, &begin)
	p.want(200, "POST", "/api/v1/auth/totp/confirm", map[string]string{"code": e.code(begin.Secret)}, nil)
	p.want(403, "POST", "/api/v1/import/pihole/preview", map[string]any{"url": "x"}, nil)
	p.want(403, "POST", "/api/v1/import/pihole/apply", map[string]any{"id": "x"}, nil)
}

func TestTeleporterImport(t *testing.T) {
	// A Pi-hole 5 Teleporter file (tar.gz of JSON tables).
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, s := range map[string]string{
		"group.json":               `[{"id":0,"enabled":1,"name":"Default"}]`,
		"adlist.json":              `[{"id":1,"address":"https://example.com/ads.txt","enabled":1}]`,
		"adlist_by_group.json":     `[{"adlist_id":1,"group_id":0}]`,
		"blacklist.exact.json":     `[{"id":1,"type":1,"domain":"ads.example.com","enabled":1}]`,
		"domainlist_by_group.json": `[{"domainlist_id":1,"group_id":0}]`,
		"client.json":              `[{"id":1,"ip":"192.168.1.30","comment":"NAS"}]`,
		"client_by_group.json":     `[{"client_id":1,"group_id":0}]`,
	} {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(s)), Typeflag: tar.TypeReg})
		tw.Write([]byte(s))
	}
	tw.Close()
	gz.Close()

	e := newEnv(t)
	admin, _ := e.setupAdmin()
	before := configJSON(t, e.api.Store.State())
	if code, body := admin.upload("/api/v1/import/pihole/teleporter", []byte("not a backup"), nil); code != 400 || !strings.Contains(body, "Teleporter") {
		t.Fatalf("junk file: %d %s", code, body)
	}
	if configJSON(t, e.api.Store.State()) != before {
		t.Fatal("a refused file changed something")
	}
	code, body := admin.upload("/api/v1/import/pihole/teleporter", buf.Bytes(), nil)
	if code != 200 {
		t.Fatalf("upload: %d %s", code, body)
	}
	var prev struct {
		ID   string
		Plan adguard.Plan
	}
	json.Unmarshal([]byte(body), &prev)
	if prev.Plan.Product != "Pi-hole" || prev.Plan.Version != "5" {
		t.Fatalf("plan %+v", prev.Plan)
	}
	if configJSON(t, e.api.Store.State()) != before {
		t.Fatal("reading the file changed something")
	}
	var res importResult
	admin.want(200, "POST", "/api/v1/import/pihole/apply", map[string]any{"id": prev.ID, "sections": []string{"lists", "rules", "devices"}}, &res)
	if res.Lists != 1 || res.Rules != 1 || res.Devices != 1 || res.Undo == 0 {
		t.Fatalf("result %+v", res)
	}
	admin.want(204, "POST", fmt.Sprintf("/api/v1/config/versions/%d/restore", res.Undo), map[string]any{}, nil)
	if configJSON(t, e.api.Store.State()) != before {
		t.Error("undo didn't restore the settings")
	}
}
