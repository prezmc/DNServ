package neighbors

import (
	"encoding/binary"
	"net/netip"
	"syscall"
)

// Neighbor states worth trusting (see ip-neighbour(8)): the address was
// confirmed recently, or at some point and not contradicted since.
const usable = 0x02 | 0x04 | 0x08 | 0x10 | 0x80 // REACHABLE, STALE, DELAY, PROBE, PERMANENT

// readNetlink dumps the neighbor table (IPv4 and IPv6) over rtnetlink.
// It needs no privileges.
func readNetlink() ([]Entry, error) {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWNEIGH {
			continue
		}
		if e, ok := parseNeigh(m.Data); ok {
			out = append(out, e)
		}
	}
	return out, nil
}

// parseNeigh reads one ndmsg and its attributes.
func parseNeigh(b []byte) (Entry, bool) {
	const hdr = 12 // struct ndmsg
	if len(b) < hdr {
		return Entry{}, false
	}
	family := b[0]
	ifindex := int(int32(binary.NativeEndian.Uint32(b[4:8])))
	state := binary.NativeEndian.Uint16(b[8:10])
	if state&usable == 0 {
		return Entry{}, false
	}
	var e Entry
	for rest := b[hdr:]; len(rest) >= 4; {
		l := int(binary.NativeEndian.Uint16(rest[0:2]))
		typ := binary.NativeEndian.Uint16(rest[2:4])
		if l < 4 || l > len(rest) {
			break
		}
		data := rest[4:l]
		switch typ {
		case 1: // NDA_DST
			if family == syscall.AF_INET && len(data) == 4 {
				e.IP = netip.AddrFrom4([4]byte(data))
			} else if family == syscall.AF_INET6 && len(data) == 16 {
				e.IP = netip.AddrFrom16([16]byte(data))
			}
		case 2: // NDA_LLADDR
			if len(data) == 6 {
				e.MAC = macString(data)
			}
		}
		adv := (l + 3) &^ 3
		if adv > len(rest) {
			break
		}
		rest = rest[adv:]
	}
	if !e.IP.IsValid() || e.MAC == "" {
		return Entry{}, false
	}
	e.Dev = ifName(ifindex)
	return e, true
}

func macString(b []byte) string {
	const hexd = "0123456789abcdef"
	out := make([]byte, 0, 17)
	for i, x := range b {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, hexd[x>>4], hexd[x&15])
	}
	return string(out)
}

// Link is one network interface as far as LANInterfaces cares.
type Link struct {
	Name  string
	Kind  string // "veth", "macvlan", "ipvlan", "bridge", ... ("" for a physical port)
	Flags uint32
}

// readLinks dumps this network namespace's interfaces over rtnetlink.
func readLinks() ([]Link, error) {
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	msgs, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		return nil, err
	}
	var out []Link
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
			continue
		}
		l := Link{Flags: binary.NativeEndian.Uint32(m.Data[8:12])}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			continue
		}
		for _, a := range attrs {
			switch a.Attr.Type {
			case syscall.IFLA_IFNAME:
				l.Name = cString(a.Value)
			case 18: // IFLA_LINKINFO, nested
				l.Kind = linkKind(a.Value)
			}
		}
		out = append(out, l)
	}
	return out, nil
}

// linkKind finds IFLA_INFO_KIND inside IFLA_LINKINFO.
func linkKind(b []byte) string {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b[0:2]))
		typ := binary.NativeEndian.Uint16(b[2:4])
		if l < 4 || l > len(b) {
			return ""
		}
		if typ == 1 { // IFLA_INFO_KIND
			return cString(b[4:l])
		}
		adv := (l + 3) &^ 3
		if adv > len(b) {
			return ""
		}
		b = b[adv:]
	}
	return ""
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
