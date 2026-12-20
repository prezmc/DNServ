package pihole

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
	"github.com/prezmc/dnserv/internal/adguard"
	_ "modernc.org/sqlite" // reads gravity.db from a Pi-hole 6 Teleporter file
)

// Limits on a Teleporter file, which is uploaded and so untrusted. Real
// ones are well under a megabyte: lists are stored as addresses, not their
// contents.
const (
	// MaxTeleporter bounds the uploaded file.
	MaxTeleporter = 32 << 20
	// maxEntry bounds one file inside it once unpacked.
	maxEntry = 64 << 20
	// maxEntries bounds how many files are looked at.
	maxEntries = 2000
	// maxRows bounds the rows read from each table.
	maxRows = 100000
)

// ErrNotTeleporter means the file isn't a Pi-hole Teleporter backup.
var ErrNotTeleporter = errors.New("this isn't a Pi-hole Teleporter file. In Pi-hole, open Settings → Teleporter and press Export, then choose the file it downloads (pi-hole_…_teleporter_….zip, or .tar.gz from Pi-hole 5)")

// ReadTeleporter reads a Teleporter backup: a zip from Pi-hole 6, or a
// tar.gz from Pi-hole 5. Nothing in it is run or kept; only the tables and
// settings DNServ imports are read.
func ReadTeleporter(data []byte, name string) (*Snapshot, error) {
	r, err := ReadTeleporterRaw(data, name)
	if err != nil {
		return nil, err
	}
	return Convert(r), nil
}

// Snapshot is the AdGuard Home import's snapshot type, which both Pi-hole
// readers produce.
type Snapshot = adguard.Snapshot

// ReadTeleporterRaw reads a Teleporter file without converting it.
func ReadTeleporterRaw(data []byte, name string) (r *Raw, err error) {
	// The file comes from outside: whatever is in it, a bad file is an
	// error for this upload, never a crash.
	defer func() {
		if p := recover(); p != nil {
			r, err = nil, errors.New("the Teleporter file couldn't be read (it may be damaged)")
		}
	}()
	if len(data) > MaxTeleporter {
		return nil, fmt.Errorf("that file is larger than %d MB; a Teleporter file is usually well under 1 MB", MaxTeleporter>>20)
	}
	src := "Teleporter file"
	if n := path.Base(strings.ReplaceAll(name, `\`, "/")); n != "" && n != "." && n != "/" {
		src = "Teleporter file " + clip(n, 80)
	}
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		return readV6(data, src)
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}):
		return readV5(data, src)
	}
	return nil, ErrNotTeleporter
}

// clip keeps a file name to n printable characters, as it's shown on the
// page and written to the log.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > n {
		s = string(r[:n])
	}
	return s
}

// readAll reads at most maxEntry bytes.
func readAll(r io.Reader, name string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxEntry+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s in the Teleporter file: %w", name, err)
	}
	if len(b) > maxEntry {
		return nil, fmt.Errorf("%s in the Teleporter file is too large", name)
	}
	return b, nil
}

// ---- Pi-hole 6: zip with etc/pihole/pihole.toml and etc/pihole/gravity.db

func readV6(data []byte, src string) (*Raw, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, ErrNotTeleporter
	}
	if len(zr.File) > maxEntries {
		return nil, ErrNotTeleporter
	}
	var tomlData, gravity []byte
	for _, f := range zr.File {
		var dst *[]byte
		switch path.Clean(strings.TrimPrefix(f.Name, "/")) {
		case "etc/pihole/pihole.toml":
			dst = &tomlData
		case "etc/pihole/gravity.db":
			dst = &gravity
		default:
			continue
		}
		if f.UncompressedSize64 > maxEntry {
			return nil, fmt.Errorf("%s in the Teleporter file is too large", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("reading %s in the Teleporter file: %w", f.Name, err)
		}
		*dst, err = readAll(rc, f.Name)
		rc.Close()
		if err != nil {
			return nil, err
		}
	}
	if tomlData == nil && gravity == nil {
		return nil, ErrNotTeleporter
	}
	r := &Raw{Source: src, Version: "6"}
	if tomlData != nil {
		if err := toml.Unmarshal(tomlData, &r.Config); err != nil {
			return nil, fmt.Errorf("pihole.toml in the Teleporter file can't be read: %v", tomlErr(err))
		}
	} else {
		r.Missing = append(r.Missing, "DNS and DHCP settings")
	}
	if gravity != nil {
		if err := readGravity(gravity, r); err != nil {
			return nil, err
		}
	} else {
		r.Missing = append(r.Missing, "lists, domains, groups and clients")
	}
	return r, nil
}

func tomlErr(err error) string {
	var de *toml.DecodeError
	if errors.As(err, &de) {
		row, col := de.Position()
		return fmt.Sprintf("line %d, column %d: %s", row, col, de.Error())
	}
	return err.Error()
}

// tableRows is a table as rows of column -> value, the same for gravity.db
// (Pi-hole 6) and the JSON files of Pi-hole 5.
type tableRows []map[string]any

// readGravity reads the reduced gravity.db a Pi-hole 6 Teleporter file
// carries. It is opened read-only from a private temporary copy, with
// SQLite's defenses against crafted database files on.
func readGravity(data []byte, r *Raw) error {
	dir, err := os.MkdirTemp("", "dnserv-teleporter-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "gravity.db")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return err
	}
	q := url.Values{}
	q.Set("mode", "ro")
	q.Set("immutable", "1")
	for _, p := range []string{"trusted_schema(0)", "cell_size_check(1)", "query_only(1)"} {
		q.Add("_pragma", p)
	}
	db, err := sql.Open("sqlite", "file:"+file+"?"+q.Encode())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		return errors.New("gravity.db in the Teleporter file can't be read")
	}
	read := func(table string, cols ...string) (tableRows, error) {
		have, err := columns(db, table)
		if err != nil || len(have) == 0 {
			return nil, err
		}
		var use []string
		for _, c := range cols {
			if have[c] {
				use = append(use, `"`+c+`"`)
			}
		}
		if len(use) == 0 {
			return nil, nil
		}
		rows, err := db.Query(`SELECT ` + strings.Join(use, ",") + ` FROM "` + table + `" LIMIT ` + strconv.Itoa(maxRows+1))
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out tableRows
		for rows.Next() {
			vals := make([]any, len(use))
			ptrs := make([]any, len(use))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				return nil, err
			}
			m := map[string]any{}
			for i, c := range use {
				m[strings.Trim(c, `"`)] = vals[i]
			}
			out = append(out, m)
			if len(out) > maxRows {
				return nil, fmt.Errorf("the %s table in the Teleporter file has more than %d rows", table, maxRows)
			}
		}
		return out, rows.Err()
	}
	var t tables
	steps := []struct {
		dst   *tableRows
		table string
		cols  []string
	}{
		{&t.groups, "group", []string{"id", "enabled", "name"}},
		{&t.adlists, "adlist", []string{"id", "address", "enabled", "comment", "type"}},
		{&t.domains, "domainlist", []string{"id", "type", "domain", "enabled", "comment"}},
		{&t.clients, "client", []string{"id", "ip", "comment"}},
		{&t.adlistGroups, "adlist_by_group", []string{"adlist_id", "group_id"}},
		{&t.domainGroups, "domainlist_by_group", []string{"domainlist_id", "group_id"}},
		{&t.clientGroups, "client_by_group", []string{"client_id", "group_id"}},
	}
	for _, s := range steps {
		if *s.dst, err = read(s.table, s.cols...); err != nil {
			return fmt.Errorf("gravity.db in the Teleporter file: %v", err)
		}
	}
	t.fill(r)
	return nil
}

func columns(db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out[n] = true
	}
	return out, rows.Err()
}

// ---- Pi-hole 5: tar.gz with JSON tables and config files

func readV5(data []byte, src string) (*Raw, error) {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, ErrNotTeleporter
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	var total int64
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || n > maxEntries {
			return nil, ErrNotTeleporter
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			continue
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "/"))
		if !wantedV5(name) {
			continue
		}
		b, err := readAll(tr, name)
		if err != nil {
			return nil, err
		}
		if total += int64(len(b)); total > maxEntry {
			return nil, errors.New("the Teleporter file unpacks to too much data")
		}
		files[name] = b
	}
	if files["adlist.json"] == nil && files["group.json"] == nil && files["setupVars.conf"] == nil {
		return nil, ErrNotTeleporter
	}
	r := &Raw{Source: src, Version: "5"}
	var t tables
	tablesJSON := []struct {
		dst  *tableRows
		file string
	}{
		{&t.groups, "group.json"},
		{&t.adlists, "adlist.json"},
		{&t.clients, "client.json"},
		{&t.adlistGroups, "adlist_by_group.json"},
		{&t.domainGroups, "domainlist_by_group.json"},
		{&t.clientGroups, "client_by_group.json"},
	}
	for _, x := range tablesJSON {
		if b := files[x.file]; b != nil {
			if err := json.Unmarshal(b, x.dst); err != nil {
				return nil, fmt.Errorf("%s in the Teleporter file can't be read", x.file)
			}
		}
	}
	for _, f := range []string{"whitelist.exact.json", "blacklist.exact.json", "whitelist.regex.json", "blacklist.regex.json"} {
		if b := files[f]; b != nil {
			var rows tableRows
			if err := json.Unmarshal(b, &rows); err != nil {
				return nil, fmt.Errorf("%s in the Teleporter file can't be read", f)
			}
			t.domains = append(t.domains, rows...)
		}
	}
	for _, x := range []tableRows{t.groups, t.adlists, t.clients, t.domains, t.adlistGroups, t.domainGroups, t.clientGroups} {
		if len(x) > maxRows {
			return nil, fmt.Errorf("the Teleporter file has a table with more than %d rows", maxRows)
		}
	}
	t.fill(r)
	readV5Config(files, &r.Config)
	return r, nil
}

func wantedV5(name string) bool {
	switch name {
	case "group.json", "adlist.json", "client.json", "adlist_by_group.json", "domainlist_by_group.json", "client_by_group.json",
		"whitelist.exact.json", "blacklist.exact.json", "whitelist.regex.json", "blacklist.regex.json",
		"setupVars.conf", "custom.list", "pihole-FTL.conf":
		return true
	}
	return strings.HasPrefix(name, "dnsmasq.d/") && strings.HasSuffix(name, ".conf") && !strings.Contains(name[len("dnsmasq.d/"):], "/")
}

// readV5Config reads the settings Pi-hole 5 kept in setupVars.conf,
// pihole-FTL.conf, custom.list and its dnsmasq.d files.
func readV5Config(files map[string][]byte, c *Config) {
	vars := keyValues(files["setupVars.conf"])
	for i := 1; i <= 16; i++ {
		if v := strings.TrimSpace(vars["PIHOLE_DNS_"+strconv.Itoa(i)]); v != "" {
			c.DNS.Upstreams = append(c.DNS.Upstreams, v)
		}
	}
	if v, ok := vars["BLOCKING_ENABLED"]; ok {
		on := v != "false"
		c.DNS.Blocking.Active = &on
	}
	c.DHCP.Active = vars["DHCP_ACTIVE"] == "true"
	if vars["REV_SERVER"] == "true" && vars["REV_SERVER_TARGET"] != "" {
		c.DNS.RevServers = append(c.DNS.RevServers, "true,"+vars["REV_SERVER_CIDR"]+","+vars["REV_SERVER_TARGET"]+","+vars["REV_SERVER_DOMAIN"])
	}
	ftl := keyValues(files["pihole-FTL.conf"])
	if m := ftl["BLOCKINGMODE"]; m != "" {
		c.DNS.Blocking.Mode = m
	}
	for _, line := range lines(files["custom.list"]) {
		c.DNS.Hosts = append(c.DNS.Hosts, line)
	}
	for name, b := range files {
		if !strings.HasPrefix(name, "dnsmasq.d/") {
			continue
		}
		for _, line := range lines(b) {
			k, v, ok := strings.Cut(line, "=")
			switch {
			case !ok:
			case k == "cname":
				c.DNS.CNAMERecords = append(c.DNS.CNAMERecords, v)
			case k == "dhcp-host":
				c.DHCP.Hosts = append(c.DHCP.Hosts, v)
			case k == "rev-server" && len(c.DNS.RevServers) == 0:
				if cidr, target, ok := strings.Cut(v, ","); ok {
					c.DNS.RevServers = append(c.DNS.RevServers, "true,"+cidr+","+target+",")
				}
			}
		}
	}
}

func lines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func keyValues(b []byte) map[string]string {
	out := map[string]string{}
	for _, l := range lines(b) {
		if k, v, ok := strings.Cut(l, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

// ---- shared: gravity tables -> Raw

type tables struct {
	groups, adlists, domains, clients        tableRows
	adlistGroups, domainGroups, clientGroups tableRows
}

func num(v any) (int, bool) {
	switch x := v.(type) {
	case int64:
		return int(x), true
	case float64:
		return int(x), true
	case json.Number:
		n, err := x.Int64()
		return int(n), err == nil
	case string:
		n, err := strconv.Atoi(x)
		return n, err == nil
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func text(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	}
	return ""
}

func on(v any) bool {
	if v == nil {
		return true // the column's default
	}
	n, ok := num(v)
	return !ok || n != 0
}

func (t *tables) fill(r *Raw) {
	links := func(rows tableRows, key string) map[int][]int {
		out := map[int][]int{}
		for _, row := range rows {
			id, ok1 := num(row[key])
			g, ok2 := num(row["group_id"])
			if ok1 && ok2 {
				out[id] = append(out[id], g)
			}
		}
		return out
	}
	lg, dg, cg := links(t.adlistGroups, "adlist_id"), links(t.domainGroups, "domainlist_id"), links(t.clientGroups, "client_id")
	for _, row := range t.groups {
		id, ok := num(row["id"])
		if !ok {
			continue
		}
		r.Groups = append(r.Groups, Group{ID: id, Name: text(row["name"]), Enabled: on(row["enabled"])})
	}
	for _, row := range t.adlists {
		id, _ := num(row["id"])
		typ := "block"
		if n, ok := num(row["type"]); ok && n == 1 {
			typ = "allow"
		}
		c := text(row["comment"])
		r.Lists = append(r.Lists, List{Address: text(row["address"]), Comment: &c, Groups: lg[id], Enabled: on(row["enabled"]), Type: typ})
	}
	for _, row := range t.domains {
		id, _ := num(row["id"])
		n, _ := num(row["type"])
		d := Domain{Domain: text(row["domain"]), Groups: dg[id], Enabled: on(row["enabled"])}
		switch n {
		case 0:
			d.Type, d.Kind = "allow", "exact"
		case 1:
			d.Type, d.Kind = "deny", "exact"
		case 2:
			d.Type, d.Kind = "allow", "regex"
		case 3:
			d.Type, d.Kind = "deny", "regex"
		default:
			continue
		}
		c := text(row["comment"])
		d.Comment = &c
		r.Domains = append(r.Domains, d)
	}
	for _, row := range t.clients {
		id, _ := num(row["id"])
		c := text(row["comment"])
		r.Clients = append(r.Clients, Client{Client: text(row["ip"]), Comment: &c, Groups: cg[id]})
	}
}
