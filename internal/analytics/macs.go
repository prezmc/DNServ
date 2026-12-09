package analytics

import (
	"database/sql"
	"net/netip"

	"github.com/prezmc/dnserv/internal/querylog"
	"strings"
)

// Hardware addresses. When devices are identified by hardware (MAC)
// address, the writer notes which hardware address each client IP had in
// each hour (client_mac). Reads then see every query and hourly total
// with three client columns:
//
//   - client: the device's identity, its hardware address where one was
//     noted for that hour, else its IP address as before;
//   - ip: the IP address the query came from;
//   - mac: the hardware address, or NULL.
//
// So a device that DHCP moved to another address stays one device in
// top lists, reports and the traffic map, and an address that moved to
// another device isn't counted as the old one. History from before the
// feature was on (no client_mac rows) reads exactly as it did. Only a
// table is added; nothing existing changes.
const macSchema = `
CREATE TABLE IF NOT EXISTS client_mac (
	client TEXT    NOT NULL, -- IP address
	hour   INTEGER NOT NULL, -- unix seconds / 3600
	mac    TEXT    NOT NULL,
	PRIMARY KEY (client, hour)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS client_mac_mac ON client_mac (mac, hour);
`

// MACFunc returns the hardware address at a client IP address.
type MACFunc func(netip.Addr) (string, bool)

// SetMACs starts (or, with nil, stops) noting each client's hardware
// address. Queries already noted keep theirs.
func (s *Store) SetMACs(f MACFunc) {
	if f == nil {
		s.macOf.Store(nil)
		return
	}
	s.macOf.Store(&f)
}

type macSeen struct {
	hour int64
	mac  string
}

// noteMACs records the hardware address of each client in batch, once
// per address and hour (writer goroutine only).
func (s *Store) noteMACs(tx *sql.Tx, batch []querylog.Entry) error {
	fp := s.macOf.Load()
	if fp == nil {
		return nil
	}
	f := *fp
	if s.lastMAC == nil {
		s.lastMAC = map[netip.Addr]macSeen{}
	}
	var st *sql.Stmt
	for _, e := range batch {
		mac, ok := f(e.Client)
		if !ok {
			continue
		}
		ip := e.Client.Unmap()
		seen := macSeen{e.Time.Unix() / 3600, mac}
		if s.lastMAC[ip] == seen {
			continue
		}
		if st == nil {
			var err error
			st, err = tx.Prepare(`INSERT INTO client_mac (client, hour, mac) VALUES (?,?,?)
				ON CONFLICT (client, hour) DO UPDATE SET mac = excluded.mac`)
			if err != nil {
				return err
			}
			defer st.Close()
		}
		if _, err := st.Exec(ip.String(), seen.hour, mac); err != nil {
			return err
		}
		s.lastMAC[ip] = seen
		s.hasMACs.Store(true)
	}
	return nil
}

// loadHasMACs notes whether any hardware addresses were ever recorded.
func (s *Store) loadHasMACs() {
	var n int
	if s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM client_mac)`).Scan(&n) == nil {
		s.hasMACs.Store(n == 1)
	}
}

// byMAC fixes, for one query, whether reads join the hardware
// addresses in (only once any were recorded, so a server that never
// turned the feature on reads its tables directly).
func (s *Store) byMAC(q *Query) {
	q.withMACs = s.hasMACs.Load()
}

// queriesFrom is the individual queries with the three client columns.
func queriesFrom(q *Query) string {
	if !q.withMACs {
		return `(SELECT *, client AS ip, NULL AS mac FROM queries)`
	}
	return `(SELECT q.t AS t, COALESCE(m.mac, q.client) AS client, q.client AS ip, m.mac AS mac, q.name AS name,
		q.qtype AS qtype, q.result AS result, q.rcode AS rcode, q.answers AS answers, q.ms AS ms, q.allowed AS allowed,
		q.rule AS rule, q.list AS list, q.ips AS ips, q.cnames AS cnames, q.upstream AS upstream, q.ttl AS ttl,
		q.client_id AS client_id
		FROM queries q LEFT JOIN client_mac m ON m.client = q.client AND m.hour = q.t / 3600000000)`
}

// hourlyFrom is the hourly totals with the three client columns.
func hourlyFrom(q *Query) string {
	if !q.withMACs {
		return `(SELECT *, client AS ip, NULL AS mac FROM hourly)`
	}
	return `(SELECT h.hour AS hour, h.name AS name, COALESCE(m.mac, h.client) AS client, h.client AS ip, m.mac AS mac,
		h.result AS result, h.n AS n, h.ms AS ms
		FROM hourly h LEFT JOIN client_mac m ON m.client = h.client AND m.hour = h.hour)`
}

// clientCond is the condition for q's devices, over a source with the
// ip and mac columns ("" when q has none). A device with hardware
// addresses matches them, and its IP addresses only where no hardware
// address was noted; a device known only by IP address matches its
// addresses whoever held them.
func clientCond(q *Query, args []any) (string, []any) {
	if len(q.Clients) == 0 && len(q.MACs) == 0 {
		return "", args
	}
	var or []string
	pre := ""
	if len(q.MACs) > 0 {
		// First the addresses the device ever had (an index lookup),
		// then the exact hours.
		pre = "ip IN (SELECT client FROM client_mac WHERE mac IN (" + placeholders(len(q.MACs)) + "))"
		for _, m := range q.MACs {
			args = append(args, m)
		}
		if len(q.Clients) > 0 {
			pre = "(" + pre + " OR ip IN (" + placeholders(len(q.Clients)) + "))"
			for _, c := range q.Clients {
				args = append(args, c)
			}
		}
		or = append(or, "mac IN ("+placeholders(len(q.MACs))+")")
		for _, m := range q.MACs {
			args = append(args, m)
		}
		if len(q.Clients) > 0 {
			or = append(or, "(mac IS NULL AND ip IN ("+placeholders(len(q.Clients))+"))")
		}
	} else {
		or = append(or, "ip IN ("+placeholders(len(q.Clients))+")")
	}
	for _, c := range q.Clients {
		args = append(args, c)
	}
	if pre != "" {
		return "(" + pre + " AND (" + strings.Join(or, " OR ") + "))", args
	}
	return "(" + strings.Join(or, " OR ") + ")", args
}

// andClients adds q's device condition to a WHERE clause.
func andClients(q *Query, w string, args []any) (string, []any) {
	c, args := clientCond(q, args)
	if c == "" {
		return w, args
	}
	return w + " AND " + c, args
}

// LastIP returns the IP address mac had most recently in this server's
// history, if any.
func (s *Store) LastIP(mac string) (netip.Addr, bool) {
	var ip string
	if s.db.QueryRow(`SELECT client FROM client_mac WHERE mac = ? ORDER BY hour DESC LIMIT 1`, mac).Scan(&ip) != nil {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(ip)
	return a, err == nil
}
