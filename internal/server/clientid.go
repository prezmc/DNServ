package server

import (
	"strings"

	"github.com/prezmc/dnserv/internal/store"
)

// idFromSNI takes a device's encrypted-DNS ID from the name a DNS over
// TLS or QUIC client asked for: "kids-ipad.dns.example" carries
// "kids-ipad" when that is a device's ID. A first label that isn't one
// (the server's own name, say) is no ID.
func (s *Server) idFromSNI(sni string) string {
	i := strings.IndexByte(sni, '.')
	if i <= 0 {
		return ""
	}
	id := strings.ToLower(sni[:i])
	if !s.policy.Load().KnownID(id) {
		return ""
	}
	return id
}

// idFromPath takes a device's ID from a DNS over HTTPS path:
// /dns-query/kids-ipad. Any well-formed ID is kept, known or not, so the
// query log shows it even before a device has it.
func idFromPath(base, path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, strings.TrimSuffix(base, "/")+"/")
	if !ok || rest == "" {
		return "", ok
	}
	rest = strings.ToLower(strings.TrimSuffix(rest, "/"))
	if !store.ValidClientID(rest) {
		return "", false
	}
	return rest, true
}
