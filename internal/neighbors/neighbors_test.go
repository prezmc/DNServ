package neighbors

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNormalizeMAC(t *testing.T) {
	for in, want := range map[string]string{
		"AA:BB:CC:DD:EE:FF": "aa:bb:cc:dd:ee:ff",
		"aa-bb-cc-dd-ee-0f": "aa:bb:cc:dd:ee:0f",
		"aabb.ccdd.eeff":    "aa:bb:cc:dd:ee:ff",
		"00:00:00:00:00:00": "",
		"ff:ff:ff:ff:ff:ff": "",
		"192.168.1.1":       "",
		"nope":              "",
	} {
		if got := NormalizeMAC(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if !Private("da:a1:19:00:00:01") || Private("00:1a:2b:00:00:01") {
		t.Error("private address check")
	}
}

func TestParseProcARP(t *testing.T) {
	in := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.20     0x1         0x2         AA:BB:CC:DD:EE:01     *        eth0
192.168.1.21     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.22     0x1         0x2         aa:bb:cc:dd:ee:02     *        br0
`
	got, err := parseProcARP(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	got = tidy(got)
	if len(got) != 2 || got[0].MAC != "aa:bb:cc:dd:ee:01" || got[1].Dev != "br0" {
		t.Fatalf("%+v", got)
	}
}

func TestParseNeigh(t *testing.T) {
	// ndmsg: AF_INET, ifindex 0, state REACHABLE; NDA_DST and NDA_LLADDR.
	b := []byte{2, 0, 0, 0, 0, 0, 0, 0, 0x02, 0, 0, 0}
	b = append(b, 8, 0, 1, 0, 192, 168, 1, 30)
	b = append(b, 10, 0, 2, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03, 0, 0)
	e, ok := parseNeigh(b)
	if !ok || e.IP != netip.MustParseAddr("192.168.1.30") || e.MAC != "aa:bb:cc:dd:ee:03" {
		t.Fatalf("%+v %v", e, ok)
	}
	b[8] = 0x20 // FAILED
	if _, ok := parseNeigh(b); ok {
		t.Fatal("failed entry used")
	}
}

// The helper writes the table; DNServ reads it, and stops using it when
// the helper stops.
func TestHelperAndTable(t *testing.T) {
	dir := t.TempDir()
	entries := []Entry{{IP: netip.MustParseAddr("192.168.1.20"), MAC: "aa:bb:cc:dd:ee:01"}, {IP: netip.MustParseAddr("fd00::20"), MAC: "aa:bb:cc:dd:ee:01"}}
	h := &Helper{Dir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Every: 10 * time.Millisecond,
		Read: func() ([]Entry, error) { return entries, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- h.Run(ctx) }()
	path := filepath.Join(dir, FileName)
	tab := NewTable(path)
	for i := 0; ; i++ {
		tab.Refresh()
		if tab.Status().Running {
			break
		}
		if i > 200 {
			t.Fatal("table never read")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if m, ok := tab.MAC(netip.MustParseAddr("::ffff:192.168.1.20")); !ok || m != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("MAC = %q %v", m, ok)
	}
	if ips := tab.IPsOf([]string{"aa:bb:cc:dd:ee:01"}); len(ips) != 2 {
		t.Fatalf("IPsOf = %v", ips)
	}
	if ip, ok := tab.IPOf("aa:bb:cc:dd:ee:01"); !ok || !ip.Is4() {
		t.Fatalf("IPOf = %v", ip)
	}
	cancel()
	<-done
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file left behind")
	}
	tab.Refresh()
	if _, ok := tab.MAC(netip.MustParseAddr("192.168.1.20")); ok || tab.Status().Running {
		t.Fatal("table still used after the helper stopped")
	}

	// A stale file (helper killed) is ignored too.
	tab = NewTable(path)
	tab.now = func() time.Time { return time.Now().Add(Stale + time.Minute) }
	if err := writeFile(path, Snapshot{Updated: time.Now(), Entries: entries}); err != nil {
		t.Fatal(err)
	}
	tab.Refresh()
	if _, ok := tab.MAC(netip.MustParseAddr("192.168.1.20")); ok {
		t.Fatal("stale table used")
	}
}
