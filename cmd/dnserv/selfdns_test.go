package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/miekg/dns"

	"github.com/prezmc/dnserv/internal/server"
)

type fakeResolver struct {
	ip    string
	asked int
}

func (f *fakeResolver) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	f.asked++
	m := new(dns.Msg)
	m.SetReply(q)
	if q.Question[0].Qtype == dns.TypeA {
		rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A " + f.ip)
		m.Answer = append(m.Answer, rr)
	}
	return m, nil
}

func TestSelfDNSDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	plain := &net.Dialer{}
	// The container's resolver: fails for names, dials IPs.
	base := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if net.ParseIP(host) == nil {
			if host == "missing.example" {
				return nil, &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
			}
			return nil, &net.OpError{Op: "dial", Err: &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}}
		}
		return plain.DialContext(ctx, network, addr)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r := &fakeResolver{ip: "127.0.0.1"}
	dial := selfDNSDial(base, func() server.Resolver { return r }, log)

	c, err := dial(context.Background(), "tcp", net.JoinHostPort("lists.example", port))
	if err != nil {
		t.Fatalf("fallback dial: %v", err)
	}
	c.Close()
	if r.asked == 0 {
		t.Fatal("upstream path not asked")
	}

	// A name that doesn't exist stays an error, without asking upstream.
	r.asked = 0
	_, err = dial(context.Background(), "tcp", net.JoinHostPort("missing.example", port))
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound || r.asked != 0 {
		t.Fatalf("not found: err=%v asked=%d", err, r.asked)
	}

	// No upstream path yet: the original error comes back.
	none := selfDNSDial(base, func() server.Resolver { return nil }, log)
	if _, err := none(context.Background(), "tcp", net.JoinHostPort("lists.example", port)); !errors.As(err, &de) {
		t.Fatalf("want DNS error, got %v", err)
	}
}
