package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// ForwardZone sends lookups for a domain and every name below it to its
// own DNS servers instead of the usual upstream: a work network's names
// to its DNS server, say, or a lab domain to a server on the LAN. The
// answers are still filtered and cached like any other.
type ForwardZone struct {
	// Domain is the domain, such as "corp.example" or
	// "10.in-addr.arpa" for reverse lookups of 10.x addresses.
	Domain string `yaml:"domain" json:"domain"`
	// Servers are tried in order. Each is an address ("10.0.0.53",
	// "10.0.0.53:5353", "[fd00::53]") or a URL with a scheme of udp://,
	// tcp://, tls:// or https://.
	Servers []string `yaml:"servers" json:"servers"`
	Note    string   `yaml:"note,omitempty" json:"note,omitempty"`
}

// MaxForwardZones limits the forwarded domains.
const MaxForwardZones = 500

// NormalizeForwardZones cleans up forwarded domains (case, trailing dots,
// bare addresses become udp:// URLs) and checks them.
func NormalizeForwardZones(in []ForwardZone) ([]ForwardZone, error) {
	if len(in) > MaxForwardZones {
		return nil, fmt.Errorf("at most %d forwarded domains", MaxForwardZones)
	}
	out := make([]ForwardZone, 0, len(in))
	seen := map[string]bool{}
	for _, z := range in {
		z.Domain = NormalizeName(z.Domain)
		z.Domain = strings.TrimPrefix(z.Domain, "*.")
		z.Domain = strings.TrimPrefix(z.Domain, ".")
		z.Note = strings.TrimSpace(z.Note)
		if !validHostname(z.Domain) {
			return nil, fmt.Errorf("%q isn't a valid domain (like corp.example or 10.in-addr.arpa)", z.Domain)
		}
		if z.Domain == "localhost" || strings.HasSuffix(z.Domain, ".localhost") || z.Domain == "resolver.arpa" || strings.HasSuffix(z.Domain, ".resolver.arpa") {
			return nil, fmt.Errorf("%s is always answered by DNServ itself", z.Domain)
		}
		if seen[z.Domain] {
			return nil, fmt.Errorf("%s is listed twice", z.Domain)
		}
		seen[z.Domain] = true
		if len(z.Note) > 200 {
			return nil, fmt.Errorf("the note for %s is too long", z.Domain)
		}
		var servers []string
		for _, s := range z.Servers {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			n, err := ForwardServer(s)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", z.Domain, err)
			}
			servers = append(servers, n)
		}
		if len(servers) == 0 {
			return nil, fmt.Errorf("%s needs at least one DNS server", z.Domain)
		}
		if len(servers) > 8 {
			return nil, fmt.Errorf("%s: at most 8 servers", z.Domain)
		}
		z.Servers = servers
		out = append(out, z)
	}
	return out, nil
}

// ForwardServer turns "10.0.0.53", "10.0.0.53:5353", "fd00::53" or an
// upstream URL into an upstream URL.
func ForwardServer(s string) (string, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return "udp://" + ap.String(), nil
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		if a.Zone() != "" {
			return "", fmt.Errorf("use an address without a zone (%%): %s", s)
		}
		return "udp://" + netip.AddrPortFrom(a.Unmap(), 53).String(), nil
	}
	if !strings.Contains(s, "://") {
		return "", fmt.Errorf("%q isn't an IP address or a server address like tls://dns.example", s)
	}
	if err := validateUpstream(s); err != nil {
		return "", fmt.Errorf("%q: %w", s, err)
	}
	u, _ := url.Parse(s)
	if u.Host == "" {
		return "", fmt.Errorf("%q has no server", s)
	}
	return s, nil
}
