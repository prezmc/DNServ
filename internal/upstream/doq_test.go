package upstream

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// doqServer answers A lookups over DoQ with 192.0.2.53 and counts the
// connections it accepts.
func doqServer(t *testing.T) (addr string, roots *x509.CertPool, conns *atomic.Int64, closeAll func()) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	leaf, _ := x509.ParseCertificate(der)
	roots = x509.NewCertPool()
	roots.AddCert(leaf)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	conns = new(atomic.Int64)
	var mu sync.Mutex
	var live []*quic.Conn
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			conns.Add(1)
			mu.Lock()
			live = append(live, c)
			mu.Unlock()
			go func() {
				for {
					st, err := c.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						var n uint16
						binary.Read(st, binary.BigEndian, &n)
						buf := make([]byte, n)
						io.ReadFull(st, buf)
						q := new(dns.Msg)
						if q.Unpack(buf) != nil || q.Id != 0 {
							st.CancelWrite(2)
							return
						}
						r := new(dns.Msg)
						r.SetReply(q)
						r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 53)}}
						out, _ := r.Pack()
						st.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
						st.Close()
					}()
				}
			}()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), roots, conns, func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range live {
			c.CloseWithError(0, "bye")
		}
	}
}

func TestDoQUpstream(t *testing.T) {
	addr, roots, conns, closeAll := doqServer(t)
	u, _ := url.Parse("quic://" + addr)
	d := newDoQ(u, NewBootstrap(nil, time.Second), 2*time.Second)
	d.tls.RootCAs = roots
	ask := func(name string) {
		t.Helper()
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		q.Id = 4321
		r, err := d.Exchange(context.Background(), q)
		if err != nil || len(r.Answer) != 1 || r.Id != 4321 {
			t.Fatalf("%s: %v %v", name, r, err)
		}
	}
	ask("a.example.")
	ask("b.example.")
	if conns.Load() != 1 {
		t.Fatalf("queries should share one connection, got %d", conns.Load())
	}
	// The server drops the connection: the next query redials.
	closeAll()
	time.Sleep(100 * time.Millisecond)
	ask("c.example.")
	if conns.Load() != 2 {
		t.Fatalf("want a fresh connection after the server closed, got %d", conns.Load())
	}
	if d.String() != "quic://"+addr {
		t.Fatal(d.String())
	}
}
