package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"

	"github.com/prezmc/dnserv/internal/config"
)

func doqAsk(t *testing.T, c *quic.Conn, name string, id uint16) (*dns.Msg, error) {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	q.Id = id
	raw, _ := q.Pack()
	st, err := c.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.SetDeadline(time.Now().Add(3 * time.Second))
	msg := binary.BigEndian.AppendUint16(nil, uint16(len(raw)))
	st.Write(append(msg, raw...))
	st.Close()
	var n uint16
	if err := binary.Read(st, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(st, buf); err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	return m, m.Unpack(buf)
}

func TestDoQ(t *testing.T) {
	up := &fakeResolver{}
	dir := t.TempDir()
	s, _ := newTestServer(t, func(c *config.Config) {
		c.DNS.TLS.DoQListen = []string{"127.0.0.1:0"}
		c.DNS.TLS.DoTListen, c.DNS.TLS.DoHListen = nil, nil // defaults are privileged ports
		c.DataDir = dir
	}, up)
	cert, _, _, err := LoadOrCreateCert(s.cfg.DNS.TLS, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.StartEncrypted(cert, nil); err != nil {
		t.Fatal(err)
	}
	addrs := s.QUICAddrs()
	if len(addrs) != 1 {
		t.Fatalf("doq addrs %v", addrs)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := quic.DialAddr(ctx, addrs[0], &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	// Several queries on one connection, each on its own stream.
	for _, name := range []string{"one.example", "two.example", "ads.example"} {
		m, err := doqAsk(t, c, name, 0)
		if err != nil || len(m.Answer) != 1 || m.Id != 0 {
			t.Fatalf("%s: %v %v", name, m, err)
		}
		if name == "ads.example" && !m.Answer[0].(*dns.A).A.IsUnspecified() {
			t.Fatalf("blocked over DoQ too: %v", m)
		}
	}
	// A non-zero ID is a protocol error: the stream is reset, no answer.
	if m, err := doqAsk(t, c, "three.example", 1234); err == nil {
		t.Fatalf("non-zero id should be refused, got %v", m)
	}
	// Wrong ALPN is refused.
	if c2, err := quic.DialAddr(ctx, addrs[0], &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil); err == nil {
		c2.CloseWithError(0, "")
		t.Fatal("non-doq ALPN should be refused")
	}
	if up.calls.Load() != 2 {
		t.Fatalf("upstream calls = %d", up.calls.Load())
	}
}
