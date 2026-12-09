package neighbors

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

// Helper is the neighbor-table helper container (dnserv -neighbors).
type Helper struct {
	// Dir is where the file goes: the volume shared with DNServ.
	Dir     string
	Version string
	Log     *slog.Logger
	// Every is how often the table is read (default 5s).
	Every time.Duration
	// Read reads the host's neighbor table (default ReadHost).
	Read func() ([]Entry, error)
}

// Run writes the table until ctx ends.
func (h *Helper) Run(ctx context.Context) error {
	every := h.Every
	if every <= 0 {
		every = 5 * time.Second
	}
	read := h.Read
	if read == nil {
		read = ReadHost
	}
	host, _ := os.Hostname()
	var last []Entry
	var wrote time.Time
	failing := false
	for {
		entries, err := read()
		switch {
		case err != nil:
			if !failing {
				h.Log.Warn("can't read the neighbor table", "err", err)
			}
			failing = true
		default:
			if failing {
				h.Log.Info("reading the neighbor table again")
			}
			failing = false
			if !reflect.DeepEqual(entries, last) || time.Since(wrote) >= Heartbeat {
				s := Snapshot{Version: h.Version, Host: host, Updated: time.Now().UTC(), Entries: entries}
				if err := writeFile(filepath.Join(h.Dir, FileName), s); err != nil {
					h.Log.Warn("can't write the neighbor table for DNServ", "err", err)
				} else {
					if last == nil {
						h.Log.Info("sharing the neighbor table with DNServ", "entries", len(entries), "file", filepath.Join(h.Dir, FileName))
					}
					last, wrote = entries, time.Now()
				}
			}
		}
		select {
		case <-ctx.Done():
			// DNServ stops using the table once the file goes stale; take
			// it away now so it stops at once.
			_ = os.Remove(filepath.Join(h.Dir, FileName))
			return nil
		case <-time.After(every):
		}
	}
}

func writeFile(path string, s Snapshot) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadHost reads this network namespace's neighbor table: netlink where
// it works, else /proc/net/arp (IPv4 only).
func ReadHost() ([]Entry, error) {
	entries, err := readNetlink()
	if err == nil {
		return tidy(entries), nil
	}
	f, ferr := os.Open("/proc/net/arp")
	if ferr != nil {
		return nil, err
	}
	defer f.Close()
	entries, perr := parseProcARP(f)
	if perr != nil {
		return nil, perr
	}
	return tidy(entries), nil
}

// tidy drops unusable rows and sorts the rest, so an unchanged table
// compares equal.
func tidy(in []Entry) []Entry {
	out := in[:0]
	for _, e := range in {
		e.MAC = NormalizeMAC(e.MAC)
		if e.MAC == "" || !e.IP.IsValid() || e.IP.IsMulticast() || e.IP.IsUnspecified() || e.IP.IsLoopback() {
			continue
		}
		e.IP = e.IP.Unmap()
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return a.IP.Compare(b.IP) })
	return slices.CompactFunc(out, func(a, b Entry) bool { return a.IP == b.IP })
}

// parseProcARP reads /proc/net/arp:
//
//	IP address       HW type     Flags       HW address            Mask     Device
//	192.168.1.20     0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
func parseProcARP(r io.Reader) ([]Entry, error) {
	var out []Entry
	sc := bufio.NewScanner(r)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[2] == "0x0" { // 0x0: incomplete
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		out = append(out, Entry{IP: ip, MAC: f[3], Dev: f[5]})
	}
	return out, sc.Err()
}

// ifName caches interface names by index.
var ifNames = map[int]string{}

func ifName(i int) string {
	if n, ok := ifNames[i]; ok {
		return n
	}
	n := ""
	if ifc, err := net.InterfaceByIndex(i); err == nil {
		n = ifc.Name
	}
	ifNames[i] = n
	return n
}
