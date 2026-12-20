package neighbors

import (
	"encoding/binary"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
)

func TestLANLink(t *testing.T) {
	up := uint32(net.FlagUp | net.FlagBroadcast)
	for _, c := range []struct {
		l    Link
		want bool
	}{
		{Link{Name: "eth0", Kind: "macvlan", Flags: up}, true},
		{Link{Name: "eth0", Kind: "ipvlan", Flags: up}, true},
		{Link{Name: "eno1", Flags: up}, true},
		{Link{Name: "eth0", Kind: "veth", Flags: up}, false}, // Docker bridge network
		{Link{Name: "docker0", Kind: "bridge", Flags: up}, false},
		{Link{Name: "br-1a2b", Kind: "bridge", Flags: up}, false},
		{Link{Name: "lo", Flags: uint32(net.FlagUp | net.FlagLoopback)}, false},
		{Link{Name: "wg0", Kind: "wireguard", Flags: uint32(net.FlagUp)}, false},
	} {
		if got := lanLink(c.l); got != c.want {
			t.Errorf("%+v: %v, want %v", c.l, got, c.want)
		}
	}
}

func TestLinkKind(t *testing.T) {
	// IFLA_INFO_KIND "macvlan\0" (12 bytes), then IFLA_INFO_DATA.
	b := make([]byte, 4)
	binary.NativeEndian.PutUint16(b[0:2], 12)
	binary.NativeEndian.PutUint16(b[2:4], 1)
	b = append(b, "macvlan\x00"...)
	b = append(b, 4, 0, 2, 0)
	if k := linkKind(b); k != "macvlan" {
		t.Fatalf("kind %q", k)
	}
	if k := linkKind([]byte{2, 0}); k != "" {
		t.Fatalf("short: %q", k)
	}
}

func TestTableOwnRows(t *testing.T) {
	tb := NewTable(filepath.Join(t.TempDir(), FileName))
	a, b := netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("192.168.1.21")
	tb.Set([]Entry{{IP: a, MAC: "aa:bb:cc:dd:ee:01"}})
	tb.SetOwn([]Entry{{IP: a, MAC: "aa:bb:cc:dd:ee:09"}, {IP: b, MAC: "aa:bb:cc:dd:ee:02"}})
	if m, _ := tb.MAC(a); m != "aa:bb:cc:dd:ee:09" {
		t.Fatalf("own row should win, got %q", m)
	}
	if m, _ := tb.MAC(b); m != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("own-only row: %q", m)
	}
	if s := tb.Status(); s.Own != 2 {
		t.Fatalf("status own = %d", s.Own)
	}
	// The helper's file going away keeps DNServ's own rows.
	tb.Refresh()
	if m, _ := tb.MAC(b); m != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("own rows lost on refresh: %q", m)
	}
	tb.SetOwn(nil)
	if _, ok := tb.MAC(b); ok {
		t.Fatal("cleared own rows still used")
	}
}
