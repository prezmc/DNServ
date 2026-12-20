// Package pihole reads a Pi-hole 6's settings through its API and puts
// them in the shape the AdGuard Home import already understands, so the
// same preview and import steps work for both.
//
// Nothing here touches DNS answers: it runs only when an admin asks for an
// import.
package pihole

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/prezmc/dnserv/internal/adguard"
	"github.com/prezmc/dnserv/internal/filter"
)

// Product is how Pi-hole is named in messages.
const Product = "Pi-hole"

// Raw is what Pi-hole's API answered.
type Raw struct {
	Source  string
	Version string
	Lists   []List
	Domains []Domain
	Groups  []Group
	Clients []Client
	Config  Config
	// Missing lists parts Pi-hole didn't answer.
	Missing []string
}

// List is a subscribed blocklist or allowlist (GET /api/lists).
type List struct {
	Address string  `json:"address"`
	Comment *string `json:"comment"`
	Groups  []int   `json:"groups"`
	Enabled bool    `json:"enabled"`
	Type    string  `json:"type"` // "block" or "allow"
}

// Domain is an allowed or denied domain or regex (GET /api/domains).
type Domain struct {
	Domain  string  `json:"domain"`
	Type    string  `json:"type"` // "allow" or "deny"
	Kind    string  `json:"kind"` // "exact" or "regex"
	Comment *string `json:"comment"`
	Groups  []int   `json:"groups"`
	Enabled bool    `json:"enabled"`
}

// Group is a Pi-hole group (GET /api/groups). Group 0 is Default.
type Group struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// Client is a configured client (GET /api/clients): an IP address, a
// range, a MAC address, a hostname or an interface.
type Client struct {
	Client  string  `json:"client"`
	Name    *string `json:"name"`
	Comment *string `json:"comment"`
	Groups  []int   `json:"groups"`
}

// Config is the part of GET /api/config DNServ can use.
// The same names are used in pihole.toml, in a Teleporter file.
type Config struct {
	DNS struct {
		Upstreams    []string `json:"upstreams" toml:"upstreams"`
		Hosts        []string `json:"hosts" toml:"hosts"`
		CNAMERecords []string `json:"cnameRecords" toml:"cnameRecords"`
		RevServers   []string `json:"revServers" toml:"revServers"`
		Blocking     struct {
			Active *bool  `json:"active" toml:"active"`
			Mode   string `json:"mode" toml:"mode"`
		} `json:"blocking" toml:"blocking"`
	} `json:"dns" toml:"dns"`
	DHCP struct {
		Active bool     `json:"active" toml:"active"`
		Hosts  []string `json:"hosts" toml:"hosts"`
	} `json:"dhcp" toml:"dhcp"`
	Misc struct {
		DnsmasqLines []string `json:"dnsmasq_lines" toml:"dnsmasq_lines"`
	} `json:"misc" toml:"misc"`
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

// Convert puts what Pi-hole answered in the AdGuard Home import's shape.
func Convert(r *Raw) *adguard.Snapshot {
	s := &adguard.Snapshot{Source: r.Source, Version: r.Version, Product: Product, FilteringEnabled: true, Services: map[string]adguard.Service{}, Missing: r.Missing}
	note := func(section, text, detail string) {
		s.Notes = append(s.Notes, adguard.Note{Section: section, Text: text, Detail: detail})
	}
	if a := r.Config.DNS.Blocking.Active; a != nil {
		s.FilteringEnabled = *a
	}

	// Groups that are turned off apply to nobody. Default (0) is assumed
	// on when the groups couldn't be read.
	on := map[int]bool{0: true}
	gname := map[int]string{0: "Default"}
	for _, g := range r.Groups {
		on[g.ID] = g.Enabled
		gname[g.ID] = strings.TrimSpace(g.Name)
	}
	live := func(gs []int) []int {
		var out []int
		for _, g := range gs {
			if on[g] {
				out = append(out, g)
			}
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	meets := func(gs []int, set map[int]bool) bool {
		for _, g := range gs {
			if set[g] {
				return true
			}
		}
		return false
	}
	household := map[int]bool{0: on[0]}

	// Lists: the household's are on; lists only some groups use are
	// imported off, for their groups to choose.
	var listsOn []List
	for _, l := range r.Lists {
		u := strings.TrimSpace(l.Address)
		name := str(l.Comment)
		if strings.HasPrefix(name, "Migrated from ") {
			name = ""
		}
		gs := live(l.Groups)
		f := adguard.Filter{Name: name, URL: u, Enabled: l.Enabled && meets(gs, household)}
		if l.Enabled && !f.Enabled && len(gs) > 0 {
			f.GroupsOnly = true
		}
		if l.Enabled && len(gs) > 0 {
			listsOn = append(listsOn, List{Address: u, Groups: gs, Type: l.Type})
		}
		if l.Type == "allow" {
			s.Whitelist = append(s.Whitelist, f)
		} else {
			s.Filters = append(s.Filters, f)
		}
	}

	// Domains: the household's become custom rules.
	type rule struct {
		line   string
		groups []int
	}
	var rules []rule
	for _, d := range r.Domains {
		text := d.Domain
		if d.Type == "allow" {
			text = "Allow " + text
		} else {
			text = "Block " + text
		}
		if !d.Enabled {
			note(adguard.KeyRules, text, "Turned off in Pi-hole.")
			continue
		}
		gs := live(d.Groups)
		if len(gs) == 0 {
			continue // applies to nobody
		}
		line, why := domainRule(d)
		if why != "" {
			sec := adguard.KeyRules
			if !meets(gs, household) {
				sec = adguard.KeyGroups
			}
			note(sec, text, why)
			continue
		}
		rules = append(rules, rule{line, gs})
		if meets(gs, household) {
			s.UserRules = append(s.UserRules, line)
		}
	}

	// Clients: named ones become devices; those not simply in Default put
	// their device in a group for their set of Pi-hole groups.
	type set struct {
		key  string
		ids  []int
		name string
	}
	sets := map[string]*set{}
	var order []*set
	for _, c := range r.Clients {
		id := strings.TrimSpace(c.Client)
		name := str(c.Comment)
		if name == "" {
			name = str(c.Name)
		}
		gs := live(c.Groups)
		plain := len(gs) == 1 && gs[0] == 0
		if plain && name == "" {
			continue
		}
		if !usableID(id) {
			why := "Pi-hole knows this device by its hostname or network interface; DNServ needs its IP address. Name it on the Devices page."
			if strings.HasPrefix(id, ":") {
				why = "Pi-hole matches this by network interface, which DNServ can't see. Put the devices in a group on the Devices page instead."
			}
			sec := adguard.KeyDevices
			if !plain {
				sec = adguard.KeyGroups
			}
			note(sec, joinName(name, id), why)
			continue
		}
		if name == "" {
			name = id
		}
		out := adguard.Client{Name: name, IDs: []string{id}, UseGlobalSettings: true, UseGlobalServices: true, FilteringEnabled: true}
		if !plain {
			parts := make([]string, len(gs))
			for i, g := range gs {
				parts[i] = strconv.Itoa(g)
			}
			key := strings.Join(parts, ",")
			st := sets[key]
			if st == nil {
				st = &set{key: key, ids: gs}
				sets[key] = st
				order = append(order, st)
			}
			out.Group = key // replaced with the group's name below
		}
		s.Clients = append(s.Clients, out)
	}

	// Name each set after its Pi-hole groups.
	used := map[string]int{}
	for _, st := range order {
		var names []string
		for _, g := range st.ids {
			if g != 0 {
				n := gname[g]
				if n == "" {
					n = fmt.Sprintf("Group %d", g)
				}
				names = append(names, n)
			}
		}
		st.name = strings.Join(names, " + ")
		if st.name == "" {
			st.name = "Not filtered"
		}
		used[st.name]++
	}
	householdLists := map[string]bool{}
	for _, l := range listsOn {
		if meets(l.Groups, household) {
			householdLists[l.Address] = true
		}
	}
	for _, st := range order {
		in := map[int]bool{}
		for _, g := range st.ids {
			in[g] = true
		}
		if used[st.name] > 1 && in[0] {
			st.name = "Default + " + st.name
		}
		g := adguard.Group{Name: st.name, NoHousehold: !in[0]}
		lists := []string{}
		same := in[0]
		for _, l := range listsOn {
			if meets(l.Groups, in) {
				lists = append(lists, l.Address)
				if !householdLists[l.Address] {
					same = false
				}
			}
		}
		if !same || len(lists) != len(householdLists) {
			g.Lists = lists
		}
		own := map[int]bool{}
		for k := range in {
			if k != 0 {
				own[k] = true
			}
		}
		for _, ru := range rules {
			if in[0] {
				if meets(ru.groups, own) && !meets(ru.groups, household) {
					g.Rules = append(g.Rules, ru.line)
				}
			} else if meets(ru.groups, in) {
				g.Rules = append(g.Rules, ru.line)
			}
		}
		var why []string
		switch {
		case g.Lists == nil:
			why = append(why, "the household's lists")
		case len(g.Lists) == 0:
			why = append(why, "no lists")
		case len(g.Lists) == 1:
			why = append(why, "1 list")
		default:
			why = append(why, fmt.Sprintf("%d lists", len(g.Lists)))
		}
		if len(g.Rules) == 1 {
			why = append(why, "1 rule of its own")
		} else if len(g.Rules) > 1 {
			why = append(why, fmt.Sprintf("%d rules of its own", len(g.Rules)))
		}
		if g.NoHousehold && len(s.UserRules) > 0 {
			why = append(why, "without the household's rules")
		}
		g.Why = strings.Join(why, ", ")
		s.Groups = append(s.Groups, g)
	}
	for i := range s.Clients {
		if k := s.Clients[i].Group; k != "" {
			s.Clients[i].Group = sets[k].name
		}
	}

	// DNS settings.
	for _, u := range r.Config.DNS.Upstreams {
		if v := upstream(u); v != "" {
			s.DNS.Upstreams = append(s.DNS.Upstreams, v)
		}
	}
	for _, rv := range r.Config.DNS.RevServers {
		f := strings.Split(rv, ",")
		if len(f) >= 3 && strings.TrimSpace(f[0]) == "true" {
			s.DNS.LocalPTR = append(s.DNS.LocalPTR, hostPort(strings.TrimSpace(f[2])))
		}
	}
	s.DNS.BlockingMode = map[string]string{"NULL": "null_ip", "IP": "custom_ip", "IP_NODATA_AAAA": "custom_ip", "NX": "nxdomain", "NODATA": "nodata"}[strings.ToUpper(strings.TrimSpace(r.Config.DNS.Blocking.Mode))]
	s.DNS.ProtectionEnabled = s.FilteringEnabled

	// Local names.
	for _, line := range r.Config.DNS.Hosts {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		for _, n := range f[1:] {
			s.Rewrites = append(s.Rewrites, adguard.Rewrite{Domain: n, Answer: f[0]})
		}
	}
	for _, line := range r.Config.DNS.CNAMERecords {
		f := strings.Split(line, ",")
		for i := range f {
			f[i] = strings.TrimSpace(f[i])
		}
		if len(f) > 2 {
			if _, err := strconv.Atoi(f[len(f)-1]); err == nil {
				f = f[:len(f)-1] // TTL
			}
		}
		if len(f) < 2 {
			continue
		}
		target := f[len(f)-1]
		for _, alias := range f[:len(f)-1] {
			s.Rewrites = append(s.Rewrites, adguard.Rewrite{Domain: alias, Answer: target})
		}
	}

	// DHCP.
	s.DHCPEnabled = r.Config.DHCP.Active
	for _, h := range r.Config.DHCP.Hosts {
		if l, ok := lease(h); ok {
			s.StaticLeases = append(s.StaticLeases, l)
		}
	}
	if n := len(r.Config.Misc.DnsmasqLines); n > 0 {
		note(adguard.KeyOther, fmt.Sprintf("%d extra dnsmasq lines", n), "Pi-hole passes these to its DNS engine as they are. DNServ can't read them: check whether you still need each one.")
	}
	return s
}

func joinName(name, id string) string {
	if name == "" || name == id {
		return id
	}
	return name + " (" + id + ")"
}

// usableID reports whether a Pi-hole client is an address, range or MAC.
func usableID(id string) bool {
	if _, err := netip.ParseAddr(id); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(id); err == nil {
		return true
	}
	_, err := net.ParseMAC(id)
	return err == nil
}

// wildcardRE is the regex Pi-hole writes for "add as wildcard".
var wildcardRE = regexp.MustCompile(`^\(\\\.\|\^\)((?:[a-z0-9_-]+\\\.)*[a-z0-9_-]+)\$$`)

// domainRule turns a Pi-hole domain entry into a DNServ rule, or says why
// it can't.
func domainRule(d Domain) (string, string) {
	v := strings.TrimSpace(d.Domain)
	var line string
	switch d.Kind {
	case "exact":
		line = strings.ToLower(v)
	case "regex":
		if strings.Contains(v, ";") {
			return "", "Uses Pi-hole's own regex options (like ;querytype=), which DNServ doesn't support."
		}
		if m := wildcardRE.FindStringSubmatch(strings.ToLower(v)); m != nil {
			line = "||" + strings.ReplaceAll(m[1], `\.`, ".") + "^"
		} else {
			line = "/" + v + "/"
		}
	default:
		return "", "Not a kind of entry DNServ knows."
	}
	if d.Type == "allow" {
		line = "@@" + line
	}
	if _, ok, _ := filter.ParseLine(line); !ok {
		if d.Kind == "regex" {
			return "", "DNServ can't read this regular expression (it uses Go's RE2 syntax, which has no look-arounds or back-references)."
		}
		return "", "Not a domain DNServ can read."
	}
	return line, ""
}

// upstream turns Pi-hole's "1.1.1.1", "127.0.0.1#5335" or "::1#53" into
// the address form the AdGuard Home import reads.
func upstream(u string) string {
	u = strings.TrimSpace(u)
	if u == "" {
		return ""
	}
	return hostPort(u)
}

// hostPort turns "host#port" into "host:port" (bracketed for IPv6).
func hostPort(s string) string {
	host, port, ok := strings.Cut(s, "#")
	if !ok {
		return s
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return host + ":" + port
}

// lease reads a dnsmasq dhcp-host line such as "aa:bb:cc:dd:ee:ff,
// 192.168.1.5,laptop".
func lease(line string) (adguard.Lease, bool) {
	var l adguard.Lease
	for _, f := range strings.Split(line, ",") {
		f = strings.TrimSpace(f)
		switch {
		case f == "":
		case l.MAC == "" && isMAC(f):
			l.MAC = f
		case l.IP == "" && isAddr(f):
			l.IP = f
		case l.Hostname == "" && !strings.HasPrefix(f, "id:") && !strings.HasPrefix(f, "set:") && !isDuration(f):
			l.Hostname = f
		}
	}
	return l, l.IP != "" && l.Hostname != ""
}

func isMAC(s string) bool  { _, err := net.ParseMAC(s); return err == nil }
func isAddr(s string) bool { _, err := netip.ParseAddr(strings.Trim(s, "[]")); return err == nil }

func isDuration(s string) bool {
	if s == "infinite" {
		return true
	}
	t := strings.TrimRight(s, "smhdw")
	_, err := strconv.Atoi(t)
	return err == nil
}
