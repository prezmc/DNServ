package pihole

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// gravitySQL is a reduced gravity.db like the one in a Pi-hole 6
// Teleporter file.
const gravitySQL = `
CREATE TABLE "group" (id INTEGER PRIMARY KEY, enabled BOOLEAN NOT NULL DEFAULT 1, name TEXT UNIQUE NOT NULL, description TEXT);
CREATE TABLE adlist (id INTEGER PRIMARY KEY, address TEXT NOT NULL, enabled BOOLEAN NOT NULL DEFAULT 1, comment TEXT, type INTEGER NOT NULL DEFAULT 0);
CREATE TABLE adlist_by_group (adlist_id INTEGER NOT NULL, group_id INTEGER NOT NULL, PRIMARY KEY (adlist_id, group_id)) WITHOUT ROWID;
CREATE TABLE domainlist (id INTEGER PRIMARY KEY, type INTEGER NOT NULL DEFAULT 0, domain TEXT NOT NULL, enabled BOOLEAN NOT NULL DEFAULT 1, comment TEXT);
CREATE TABLE domainlist_by_group (domainlist_id INTEGER NOT NULL, group_id INTEGER NOT NULL, PRIMARY KEY (domainlist_id, group_id)) WITHOUT ROWID;
CREATE TABLE client (id INTEGER PRIMARY KEY, ip TEXT NOT NULL UNIQUE, comment TEXT);
CREATE TABLE client_by_group (client_id INTEGER NOT NULL, group_id INTEGER NOT NULL, PRIMARY KEY (client_id, group_id)) WITHOUT ROWID;
INSERT INTO "group" VALUES (0,1,'Default',NULL),(2,1,'Kids',NULL);
INSERT INTO adlist VALUES (1,'https://example.com/ads.txt',1,'Ads',0),(2,'https://example.com/adult.txt',1,NULL,0),(3,'https://example.com/allow.txt',1,NULL,1);
INSERT INTO adlist_by_group VALUES (1,0),(2,2),(3,0);
INSERT INTO domainlist VALUES (1,1,'ads.example.com',1,NULL),(2,3,'(\.|^)tracker\.example$',1,NULL),(3,0,'good.example',1,NULL),(4,1,'games.example',1,NULL);
INSERT INTO domainlist_by_group VALUES (1,0),(2,0),(3,0),(4,2);
INSERT INTO client VALUES (1,'192.168.1.20','Kids iPad');
INSERT INTO client_by_group VALUES (1,2);
`

const piholeTOML = `
[dns]
  upstreams = [
    "127.0.0.1#5335",
    "9.9.9.9"
  ] ### CHANGED, default = []
  hosts = [ "192.168.1.1 router.lan" ]
  cnameRecords = [ "files.lan,nas.lan" ]
  revServers = [ "true,192.168.1.0/24,192.168.1.1,lan" ]
  [dns.blocking]
    active = true
    mode = "NX"
[dhcp]
  active = false
  hosts = [ "aa:bb:cc:dd:ee:01,192.168.1.40,printer" ]
[webserver.api]
  pwhash = "$BALLOON-SHA256$v=1$s=1024,t=32$abc$def"
`

func gravityDB(t *testing.T, script string) []byte {
	t.Helper()
	file := filepath.Join(t.TempDir(), "g.db")
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(script); err != nil {
		t.Fatal(err)
	}
	db.Close()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, b := range files {
		w, _ := zw.Create(name)
		w.Write(b)
	}
	zw.Close()
	return buf.Bytes()
}

func tgzOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, s := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(s)), Typeflag: tar.TypeReg})
		tw.Write([]byte(s))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestTeleporterV6(t *testing.T) {
	data := zipOf(t, map[string][]byte{
		"etc/pihole/pihole.toml": []byte(piholeTOML),
		"etc/pihole/gravity.db":  gravityDB(t, gravitySQL),
		"etc/hosts":              []byte("127.0.0.1 localhost\n"),
	})
	s, err := ReadTeleporter(data, "pi-hole_host_teleporter_2026-12-20.zip")
	if err != nil {
		t.Fatal(err)
	}
	if s.Product != "Pi-hole" || s.Version != "6" || !strings.Contains(s.Source, "teleporter") || len(s.Missing) != 0 {
		t.Errorf("snapshot %q %q %q %v", s.Product, s.Version, s.Source, s.Missing)
	}
	if len(s.Filters) != 2 || !s.Filters[0].Enabled || s.Filters[0].Name != "Ads" || !s.Filters[1].GroupsOnly || len(s.Whitelist) != 1 {
		t.Errorf("lists %+v allow %+v", s.Filters, s.Whitelist)
	}
	if want := []string{"ads.example.com", "||tracker.example^", "@@good.example"}; !slices.Equal(s.UserRules, want) {
		t.Errorf("rules %q", s.UserRules)
	}
	if len(s.Groups) != 1 || s.Groups[0].Name != "Kids" || !slices.Equal(s.Groups[0].Rules, []string{"games.example"}) || len(s.Clients) != 1 || s.Clients[0].Group != "Kids" {
		t.Errorf("groups %+v clients %+v", s.Groups, s.Clients)
	}
	if !slices.Equal(s.DNS.Upstreams, []string{"127.0.0.1:5335", "9.9.9.9"}) || s.DNS.BlockingMode != "nxdomain" || len(s.DNS.LocalPTR) != 1 {
		t.Errorf("dns %+v", s.DNS)
	}
	if len(s.Rewrites) != 2 || len(s.StaticLeases) != 1 {
		t.Errorf("rewrites %+v leases %+v", s.Rewrites, s.StaticLeases)
	}
}

func TestTeleporterV5(t *testing.T) {
	data := tgzOf(t, map[string]string{
		"group.json":                            `[{"id":0,"enabled":1,"name":"Default"},{"id":2,"enabled":1,"name":"Kids"}]`,
		"adlist.json":                           `[{"id":1,"address":"https://example.com/ads.txt","enabled":1,"comment":"Migrated from /etc/pihole/adlists.list"}]`,
		"adlist_by_group.json":                  `[{"adlist_id":1,"group_id":0}]`,
		"blacklist.exact.json":                  `[{"id":1,"type":1,"domain":"ads.example.com","enabled":1}]`,
		"whitelist.regex.json":                  `[{"id":2,"type":2,"domain":"(\\.|^)ok\\.example$","enabled":1}]`,
		"domainlist_by_group.json":              `[{"domainlist_id":1,"group_id":0},{"domainlist_id":2,"group_id":0}]`,
		"client.json":                           `[{"id":1,"ip":"192.168.1.20","comment":"Kids iPad"}]`,
		"client_by_group.json":                  `[{"client_id":1,"group_id":2}]`,
		"setupVars.conf":                        "PIHOLE_DNS_1=1.1.1.1\nPIHOLE_DNS_2=127.0.0.1#5335\nBLOCKING_ENABLED=true\nREV_SERVER=true\nREV_SERVER_CIDR=192.168.1.0/24\nREV_SERVER_TARGET=192.168.1.1\nDHCP_ACTIVE=true\n",
		"pihole-FTL.conf":                       "BLOCKINGMODE=NULL\n",
		"custom.list":                           "192.168.1.5 nas.lan\n",
		"dnsmasq.d/05-pihole-custom-cname.conf": "cname=files.lan,nas.lan\n",
		"dnsmasq.d/04-pihole-static-dhcp.conf":  "dhcp-host=aa:bb:cc:dd:ee:01,192.168.1.40,printer\n",
		"../../etc/passwd":                      "root:x:0:0",
	})
	s, err := ReadTeleporter(data, "C:\\Users\\x\\pi-hole-teleporter\n.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if s.Source != "Teleporter file pi-hole-teleporter.tar.gz" {
		t.Errorf("source %q", s.Source)
	}
	if s.Version != "5" || len(s.Filters) != 1 || s.Filters[0].Name != "" {
		t.Errorf("lists %+v", s.Filters)
	}
	if want := []string{"ads.example.com", "@@||ok.example^"}; !slices.Equal(s.UserRules, want) {
		t.Errorf("rules %q", s.UserRules)
	}
	if !slices.Equal(s.DNS.Upstreams, []string{"1.1.1.1", "127.0.0.1:5335"}) || s.DNS.BlockingMode != "null_ip" || !slices.Equal(s.DNS.LocalPTR, []string{"192.168.1.1"}) || !s.DHCPEnabled {
		t.Errorf("dns %+v", s.DNS)
	}
	if len(s.Rewrites) != 2 || len(s.StaticLeases) != 1 || len(s.Groups) != 1 {
		t.Errorf("rewrites %+v leases %+v groups %+v", s.Rewrites, s.StaticLeases, s.Groups)
	}
}

// Bad files are refused with a message, never a crash or a hang.
func TestTeleporterBadFiles(t *testing.T) {
	big := bytes.Repeat([]byte{0}, maxEntry+10)
	viewDB := gravityDB(t, `CREATE TABLE x(a); CREATE VIEW adlist AS SELECT 1 AS id, load_extension('/tmp/x') AS address;`)
	cases := map[string][]byte{
		"empty":          nil,
		"random":         []byte("hello, this is not a backup"),
		"png":            {0x89, 'P', 'N', 'G', 0, 0, 0, 0},
		"zip, unrelated": zipOf(t, map[string][]byte{"readme.txt": []byte("hi")}),
		"zip, bad toml":  zipOf(t, map[string][]byte{"etc/pihole/pihole.toml": []byte("[dns\nupstreams = ")}),
		"zip, bad db":    zipOf(t, map[string][]byte{"etc/pihole/gravity.db": []byte("SQLite format 3\x00 but then garbage")}),
		"zip, view db":   zipOf(t, map[string][]byte{"etc/pihole/gravity.db": viewDB}),
		"zip, huge":      zipOf(t, map[string][]byte{"etc/pihole/pihole.toml": big}),
		"tgz, bad json":  tgzOf(t, map[string]string{"adlist.json": "{not json"}),
		"tgz, unrelated": tgzOf(t, map[string]string{"notes.txt": "hi"}),
		"gzip, garbage":  {0x1f, 0x8b, 1, 2, 3, 4},
		"too large":      make([]byte, MaxTeleporter+1),
	}
	for name, data := range cases {
		s, err := ReadTeleporter(data, "x")
		if name == "zip, view db" {
			// A view in place of a table can't call functions (trusted
			// schema off): reading fails or finds nothing.
			if err == nil && len(s.Filters) != 0 {
				t.Errorf("%s: read %+v", name, s.Filters)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
