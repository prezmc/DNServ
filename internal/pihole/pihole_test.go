package pihole

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/prezmc/dnserv/internal/adguard"
)

// fakePihole answers like Pi-hole 6 and records every request.
type fakePihole struct {
	mu       sync.Mutex
	calls    []string
	password string
	totp     int
	signedIn bool
	out      bool
}

func ptr(s string) *string { return &s }

func (f *fakePihole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	j := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	sess := func(valid, totp bool, sid string) map[string]any {
		return map[string]any{"session": map[string]any{"valid": valid, "totp": totp, "sid": sid}}
	}
	if r.URL.Path == "/api/auth" {
		switch r.Method {
		case http.MethodGet:
			j(401, sess(false, f.totp != 0, ""))
		case http.MethodPost:
			var body struct {
				Password string `json:"password"`
				TOTP     *int   `json:"totp"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Password != f.password {
				j(401, sess(false, f.totp != 0, ""))
				return
			}
			if f.totp != 0 && body.TOTP == nil {
				j(400, map[string]any{"error": map[string]any{"key": "bad_request", "message": "No 2FA token found in JSON payload"}})
				return
			}
			if f.totp != 0 && *body.TOTP != f.totp {
				j(401, map[string]any{"error": map[string]any{"key": "unauthorized", "message": "Invalid 2FA token"}})
				return
			}
			f.signedIn = true
			j(200, sess(true, f.totp != 0, "sid123"))
		case http.MethodDelete:
			f.out = true
			w.WriteHeader(204)
		}
		return
	}
	if r.Header.Get("X-FTL-SID") != "sid123" {
		j(401, map[string]any{"error": map[string]any{"key": "unauthorized"}})
		return
	}
	switch r.URL.Path {
	case "/api/info/version":
		j(200, map[string]any{"version": map[string]any{"core": map[string]any{"local": map[string]any{"version": "v6.1.4"}}}})
	case "/api/lists":
		j(200, map[string]any{"lists": []List{
			{Address: "https://example.com/ads.txt", Comment: ptr("Migrated from /etc/pihole/adlists.list"), Groups: []int{0}, Enabled: true, Type: "block"},
			{Address: "https://example.com/adult.txt", Comment: ptr("Adult"), Groups: []int{2}, Enabled: true, Type: "block"},
			{Address: "https://example.com/off.txt", Groups: []int{0}, Enabled: false, Type: "block"},
			{Address: "https://example.com/allow.txt", Groups: []int{0}, Enabled: true, Type: "allow"},
		}})
	case "/api/domains":
		j(200, map[string]any{"domains": []Domain{
			{Domain: "ads.example.com", Type: "deny", Kind: "exact", Groups: []int{0}, Enabled: true},
			{Domain: `(\.|^)tracker\.example$`, Type: "deny", Kind: "regex", Groups: []int{0}, Enabled: true},
			{Domain: `^ad[0-9]+\.`, Type: "deny", Kind: "regex", Groups: []int{0}, Enabled: true},
			{Domain: `^x\.example$;querytype=AAAA`, Type: "deny", Kind: "regex", Groups: []int{0}, Enabled: true},
			{Domain: "good.example", Type: "allow", Kind: "exact", Groups: []int{0}, Enabled: true},
			{Domain: "games.example", Type: "deny", Kind: "exact", Groups: []int{2}, Enabled: true},
			{Domain: "old.example", Type: "deny", Kind: "exact", Groups: []int{0}, Enabled: false},
			{Domain: "ghost.example", Type: "deny", Kind: "exact", Groups: []int{3}, Enabled: true},
		}})
	case "/api/groups":
		j(200, map[string]any{"groups": []Group{{ID: 0, Name: "Default", Enabled: true}, {ID: 2, Name: "Kids", Enabled: true}, {ID: 3, Name: "Old", Enabled: false}}})
	case "/api/clients":
		j(200, map[string]any{"clients": []Client{
			{Client: "192.168.1.20", Comment: ptr("Kids iPad"), Groups: []int{2}},
			{Client: "192.168.1.21", Name: ptr("tablet.lan"), Groups: []int{0, 2}},
			{Client: "192.168.1.30", Comment: ptr("NAS"), Groups: []int{0}},
			{Client: "192.168.1.31", Groups: []int{0}},
			{Client: "laptop.lan", Comment: ptr("Laptop"), Groups: []int{2}},
			{Client: "aa:bb:cc:dd:ee:01", Comment: ptr("Printer"), Groups: []int{0}},
		}})
	case "/api/config":
		j(200, map[string]any{"config": map[string]any{
			"dns": map[string]any{
				"upstreams":    []string{"127.0.0.1#5335", "9.9.9.9", "2620:fe::fe#53"},
				"hosts":        []string{"192.168.1.1 router.lan gw.lan"},
				"cnameRecords": []string{"files.lan,nas.lan,300"},
				"revServers":   []string{"true,192.168.1.0/24,192.168.1.1#53,lan"},
				"blocking":     map[string]any{"active": true, "mode": "NULL"},
			},
			"dhcp": map[string]any{"active": true, "hosts": []string{"aa:bb:cc:dd:ee:01,192.168.1.40,printer"}},
			"misc": map[string]any{"dnsmasq_lines": []string{"server=/corp/10.0.0.1"}},
		}})
	default:
		j(404, map[string]any{"error": map[string]any{"key": "not_found"}})
	}
}

func TestFetchReadsOnlyAndSignsOut(t *testing.T) {
	f := &fakePihole{password: "pw", totp: 123456}
	srv := httptest.NewServer(f)
	defer srv.Close()

	ctx := context.Background()
	if _, err := Fetch(ctx, Conn{URL: srv.URL + "/admin/", Password: "nope"}); err != ErrAuth {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := Fetch(ctx, Conn{URL: srv.URL, Password: "pw"}); err != ErrNeedCode {
		t.Fatalf("missing code: %v", err)
	}
	if _, err := Fetch(ctx, Conn{URL: srv.URL, Password: "pw", TOTP: "111111"}); err == nil || !strings.Contains(err.Error(), "two-factor code") {
		t.Fatalf("wrong code: %v", err)
	}
	s, err := Fetch(ctx, Conn{URL: srv.URL, Password: "pw", TOTP: "123 456"})
	if err != nil {
		t.Fatal(err)
	}
	if !f.out {
		t.Error("didn't sign out of Pi-hole")
	}
	// The import must never change Pi-hole: only reads, plus signing in
	// and out.
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "GET ") && c != "POST /api/auth" && c != "DELETE /api/auth" {
			t.Errorf("Pi-hole was sent %s", c)
		}
	}
	if s.Product != "Pi-hole" || s.Version != "v6.1.4" || len(s.Missing) != 0 {
		t.Errorf("snapshot: %q %q missing %v", s.Product, s.Version, s.Missing)
	}
}

func TestFetchNotPihole6(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	_, err := Fetch(context.Background(), Conn{URL: srv.URL, Password: "x"})
	if err == nil || !strings.Contains(err.Error(), "Pi-hole 6") {
		t.Fatalf("got %v", err)
	}
}

func TestConvert(t *testing.T) {
	f := &fakePihole{password: "pw"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	r, err := FetchRaw(context.Background(), Conn{URL: srv.URL, Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	s := Convert(r)

	var lists []string
	for _, l := range s.Filters {
		lists = append(lists, l.Name+"|"+l.URL+"|"+map[bool]string{true: "on", false: "off"}[l.Enabled]+map[bool]string{true: "|groups"}[l.GroupsOnly])
	}
	want := []string{"|https://example.com/ads.txt|on", "Adult|https://example.com/adult.txt|off|groups", "|https://example.com/off.txt|off"}
	if !slices.Equal(lists, want) {
		t.Errorf("lists %q", lists)
	}
	if len(s.Whitelist) != 1 || !s.Whitelist[0].Enabled {
		t.Errorf("allowlists %+v", s.Whitelist)
	}
	wantRules := []string{"ads.example.com", "||tracker.example^", `/^ad[0-9]+\./`, "@@good.example"}
	if !slices.Equal(s.UserRules, wantRules) {
		t.Errorf("rules %q", s.UserRules)
	}

	// Kids only, and Default + Kids, become two groups.
	if len(s.Groups) != 2 {
		t.Fatalf("groups %+v", s.Groups)
	}
	kids, both := s.Groups[0], s.Groups[1]
	if kids.Name != "Kids" || !kids.NoHousehold || !slices.Equal(kids.Lists, []string{"https://example.com/adult.txt"}) || !slices.Equal(kids.Rules, []string{"games.example"}) {
		t.Errorf("kids %+v", kids)
	}
	if both.Name != "Default + Kids" || both.NoHousehold || len(both.Lists) != 3 || !slices.Equal(both.Rules, []string{"games.example"}) {
		t.Errorf("default+kids %+v", both)
	}

	byName := map[string]adguard.Client{}
	for _, c := range s.Clients {
		byName[c.Name] = c
	}
	if byName["Kids iPad"].Group != "Kids" || byName["tablet.lan"].Group != "Default + Kids" || byName["NAS"].Group != "" {
		t.Errorf("clients %+v", s.Clients)
	}
	if _, ok := byName["192.168.1.31"]; ok {
		t.Error("an unnamed client in Default only should be left alone")
	}

	if !slices.Equal(s.DNS.Upstreams, []string{"127.0.0.1:5335", "9.9.9.9", "[2620:fe::fe]:53"}) {
		t.Errorf("upstreams %q", s.DNS.Upstreams)
	}
	if !slices.Equal(s.DNS.LocalPTR, []string{"192.168.1.1:53"}) || s.DNS.BlockingMode != "null_ip" {
		t.Errorf("local %q mode %q", s.DNS.LocalPTR, s.DNS.BlockingMode)
	}
	if len(s.Rewrites) != 3 || s.Rewrites[2].Domain != "files.lan" || s.Rewrites[2].Answer != "nas.lan" {
		t.Errorf("rewrites %+v", s.Rewrites)
	}
	if !s.DHCPEnabled || len(s.StaticLeases) != 1 || s.StaticLeases[0].IP != "192.168.1.40" || s.StaticLeases[0].Hostname != "printer" {
		t.Errorf("dhcp %+v", s.StaticLeases)
	}
	notes := map[string]int{}
	for _, n := range s.Notes {
		notes[n.Section]++
	}
	// querytype regex + turned-off domain; laptop.lan by hostname; dnsmasq lines.
	if notes[adguard.KeyRules] != 2 || notes[adguard.KeyGroups] != 1 || notes[adguard.KeyOther] != 1 {
		t.Errorf("notes %+v", s.Notes)
	}
}

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.2":                  "http://192.168.1.2",
		"http://pi.hole/admin/":        "http://pi.hole",
		"https://192.168.1.2:8443/api": "https://192.168.1.2:8443",
	} {
		if got, err := NormalizeURL(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	if _, err := NormalizeURL("http://u:p@pi.hole"); err == nil {
		t.Error("credentials in the address accepted")
	}
}
