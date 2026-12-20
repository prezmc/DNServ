// Package neighbors tells DNServ which hardware (MAC) address each
// client IP address belongs to, so a device keeps its name, group and
// history when DHCP gives it a new address.
//
// DNServ itself runs on a Docker bridge network and only sees IP
// addresses. A small helper container (dnserv -neighbors) runs on the
// host's network instead, reads the host's neighbor (ARP and IPv6 ND)
// table every few seconds, and writes it to a file in the volume it
// shares with DNServ. The helper needs no privileges: reading the
// neighbor table is open to every user. DNServ reads the file when it
// changes and keeps an in-memory map, so answering a query never waits
// for anything.
package neighbors

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FileName is the helper's output, in the volume it shares with DNServ
// (the updater's socket volume, /run/dnserv-updater).
const FileName = "neighbors.json"

// Entry is one row of the host's neighbor table.
type Entry struct {
	IP  netip.Addr `json:"ip"`
	MAC string     `json:"mac"`
	Dev string     `json:"dev,omitempty"` // host interface
}

// Snapshot is what the helper writes.
type Snapshot struct {
	Version string    `json:"version,omitempty"` // the helper's
	Host    string    `json:"host,omitempty"`
	Updated time.Time `json:"updated"`
	Entries []Entry   `json:"entries"`
}

// NormalizeMAC returns s as lower-case colon-separated hex
// ("aa:bb:cc:dd:ee:ff"), or "" when it isn't a 48-bit MAC address or is
// all zeros or broadcast.
func NormalizeMAC(s string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil || len(hw) != 6 {
		return ""
	}
	if bytes.Equal(hw, make([]byte, 6)) || bytes.Equal(hw, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) {
		return ""
	}
	return hw.String()
}

// IsMAC reports whether s is a MAC address as NormalizeMAC writes it.
func IsMAC(s string) bool { return s != "" && NormalizeMAC(s) == s }

// Private reports whether mac is locally administered: phones and
// laptops that give each Wi-Fi network its own private address.
func Private(mac string) bool {
	hw, err := net.ParseMAC(mac)
	return err == nil && len(hw) > 0 && hw[0]&2 != 0
}

// Stale is how old the helper's file may be before DNServ stops using it
// (the helper rewrites it at least every Heartbeat).
const Stale = 2 * time.Minute

// Heartbeat is how often the helper rewrites the file when nothing
// changed, so DNServ can tell it is still running.
const Heartbeat = 30 * time.Second

// Table is DNServ's copy of the helper's neighbor table. The zero value
// is empty; a nil *Table is empty too.
type Table struct {
	path string
	now  func() time.Time

	byIP atomic.Pointer[map[netip.Addr]string]

	mu      sync.Mutex
	snap    Snapshot
	modTime time.Time
	readErr string
	helper  []Entry // the helper's rows in use (nil when stale)
	own     []Entry // DNServ's own table (see SetOwn)
}

// NewTable reads the helper's file at path (see Watch).
func NewTable(path string) *Table {
	t := &Table{path: path, now: time.Now}
	m := map[netip.Addr]string{}
	t.byIP.Store(&m)
	return t
}

// Path is the file the table is read from.
func (t *Table) Path() string { return t.path }

// MAC returns the hardware address at ip, from an in-memory map. It is
// safe on the DNS answer path.
func (t *Table) MAC(ip netip.Addr) (string, bool) {
	if t == nil {
		return "", false
	}
	m := t.byIP.Load()
	if m == nil || len(*m) == 0 {
		return "", false
	}
	mac, ok := (*m)[ip.Unmap()]
	return mac, ok
}

// IPsOf returns the addresses the table has for any of macs.
func (t *Table) IPsOf(macs []string) []netip.Addr {
	if t == nil || len(macs) == 0 {
		return nil
	}
	var out []netip.Addr
	for ip, mac := range *t.byIP.Load() {
		if slices.Contains(macs, mac) {
			out = append(out, ip)
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// IPOf returns one current address of mac, preferring IPv4.
func (t *Table) IPOf(mac string) (netip.Addr, bool) {
	ips := t.IPsOf([]string{mac})
	for _, ip := range ips {
		if ip.Is4() {
			return ip, true
		}
	}
	if len(ips) > 0 {
		return ips[0], true
	}
	return netip.Addr{}, false
}

// Status is what the dashboard shows about the helper on one server.
type Status struct {
	// Running is true when the helper's file is fresh.
	Running bool      `json:"running"`
	Updated time.Time `json:"updated,omitzero"`
	Entries int       `json:"entries"`
	Version string    `json:"version,omitempty"`
	Error   string    `json:"error,omitempty"`
	// Own is how many addresses DNServ knows from its own neighbor
	// table, when it has its own address on the network (macvlan, ipvlan
	// or no container). Then the helper isn't needed.
	Own int `json:"own"`
}

// Status describes the helper as last read.
func (t *Table) Status() Status {
	if t == nil {
		return Status{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := Status{Updated: t.snap.Updated, Version: t.snap.Version, Error: t.readErr, Own: len(t.own)}
	if !t.snap.Updated.IsZero() && t.now().Sub(t.snap.Updated) < Stale {
		s.Running, s.Entries = true, len(t.snap.Entries)
	}
	return s
}

// Refresh reads the file again if it changed, and empties the table
// when the helper has stopped writing it.
func (t *Table) Refresh() {
	fi, err := os.Stat(t.path)
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		if !os.IsNotExist(err) {
			t.readErr = err.Error()
		}
		t.snap, t.modTime = Snapshot{}, time.Time{}
		t.helper = nil
		t.store()
		return
	}
	if !fi.ModTime().Equal(t.modTime) {
		b, err := os.ReadFile(t.path)
		var s Snapshot
		if err == nil {
			err = json.Unmarshal(b, &s)
		}
		if err != nil {
			t.readErr = fmt.Sprintf("can't read %s: %v", filepath.Base(t.path), err)
			return
		}
		t.readErr = ""
		t.snap, t.modTime = s, fi.ModTime()
	}
	if t.snap.Updated.IsZero() || t.now().Sub(t.snap.Updated) >= Stale {
		t.helper = nil
	} else {
		t.helper = t.snap.Entries
	}
	t.store()
}

// SetOwn replaces the rows from DNServ's own neighbor table. They win
// over the helper's: DNServ saw those devices itself.
func (t *Table) SetOwn(entries []Entry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.own = entries
	t.store()
}

// store rebuilds the lookup map from the helper's and DNServ's own rows.
// The caller holds t.mu.
func (t *Table) store() {
	m := make(map[netip.Addr]string, len(t.helper)+len(t.own))
	for _, rows := range [][]Entry{t.helper, t.own} {
		for _, e := range rows {
			if mac := NormalizeMAC(e.MAC); mac != "" && e.IP.IsValid() {
				m[e.IP.Unmap()] = mac
			}
		}
	}
	t.byIP.Store(&m)
}

// Set replaces the table (for tests).
func (t *Table) Set(entries []Entry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.snap = Snapshot{Updated: t.now(), Entries: entries}
	t.helper = entries
	t.store()
}

// Watch refreshes the table every few seconds until stop is closed:
// the helper's file, and DNServ's own table through readOwn (nil: don't).
func (t *Table) Watch(stop <-chan struct{}, readOwn func() ([]Entry, error)) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	refresh := func() {
		t.Refresh()
		if readOwn != nil {
			if own, err := readOwn(); err == nil {
				t.SetOwn(own)
			}
		}
	}
	refresh()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			refresh()
		}
	}
}
