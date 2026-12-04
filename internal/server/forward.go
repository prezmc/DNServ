package server

import (
	"strings"
)

// Zones maps forwarded domains to the servers that answer them. A nil
// *Zones forwards nothing.
type Zones struct {
	byDomain map[string]Resolver
	// deepest is the most labels any domain has, so a lookup never walks
	// further up a long name than it needs to.
	deepest int
}

// NewZones builds the table from a domain-to-resolver map (domains
// normalized: lower case, no trailing dot).
func NewZones(m map[string]Resolver) *Zones {
	if len(m) == 0 {
		return nil
	}
	z := &Zones{byDomain: make(map[string]Resolver, len(m))}
	for d, r := range m {
		z.byDomain[d] = r
		if n := strings.Count(d, ".") + 1; n > z.deepest {
			z.deepest = n
		}
	}
	return z
}

// For returns the resolver for name (normalized), from the longest
// matching domain, or nil. A few map lookups, and none when no domains
// are forwarded.
func (z *Zones) For(name string) Resolver {
	if z == nil || name == "" {
		return nil
	}
	// Start at the suffix with as many labels as the deepest domain.
	labels := strings.Count(name, ".") + 1
	s := name
	for ; labels > z.deepest; labels-- {
		s = s[strings.IndexByte(s, '.')+1:]
	}
	for {
		if r, ok := z.byDomain[s]; ok {
			return r
		}
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return nil
		}
		s = s[i+1:]
	}
}

// SetForwardZones replaces the forwarded domains (nil: none). Cached
// answers are dropped, since names that moved to or from a forwarded
// domain may now have other answers.
func (s *Server) SetForwardZones(z *Zones) {
	old := s.zones.Swap(z)
	if (old != nil || z != nil) && s.cache != nil {
		s.cache.Flush()
	}
}

// resolverFor is the resolver for name: its forwarded domain's servers,
// or the usual upstream.
func (s *Server) resolverFor(name string) Resolver {
	if r := s.zones.Load().For(name); r != nil {
		return r
	}
	return s.live.Load().resolver
}
