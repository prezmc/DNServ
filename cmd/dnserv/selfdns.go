package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/prezmc/dnserv/internal/server"
)

// DNServ's own downloads (blocklists, threat feeds, update checks) look up
// names through the container's resolver, which Docker points at the host
// or router. That path can be broken while DNServ's upstreams work fine: on
// a macvlan network Docker's 127.0.0.11 forwards to the router, and a
// router that doesn't answer it makes every download fail with "server
// misbehaving". When that lookup fails, selfDNSDial asks DNServ's own
// upstream path (the one that answers clients) instead. Filtering doesn't
// apply, and nothing changes while the container's resolver works.

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// installSelfDNS adds the fallback to http.DefaultTransport, which every
// download client without its own transport uses.
func installSelfDNS(get func() server.Resolver, log *slog.Logger) {
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return
	}
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	tr.DialContext = selfDNSDial(d.DialContext, get, log)
}

func selfDNSDial(base dialFunc, get func() server.Resolver, log *slog.Logger) dialFunc {
	var lastWarn atomic.Int64
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := base(ctx, network, addr)
		var de *net.DNSError
		if err == nil || !errors.As(err, &de) || de.IsNotFound {
			return c, err
		}
		host, port, serr := net.SplitHostPort(addr)
		r := get()
		if serr != nil || r == nil {
			return nil, err
		}
		ips := lookupVia(ctx, r, host, network)
		if len(ips) == 0 {
			return nil, err
		}
		if now := time.Now().Unix(); now-lastWarn.Load() > 600 {
			lastWarn.Store(now)
			log.Warn("the container's DNS isn't answering; looking up download hosts through DNServ's upstream servers instead. Setting dns: on the container (e.g. 9.9.9.9) fixes it for good", "host", host, "err", de.Err)
		}
		errs := []error{err}
		for _, ip := range ips {
			c, derr := base(ctx, network, net.JoinHostPort(ip, port))
			if derr == nil {
				return c, nil
			}
			errs = append(errs, derr)
		}
		return nil, errors.Join(errs...)
	}
}

// lookupVia returns host's addresses from r, IPv4 first.
func lookupVia(ctx context.Context, r server.Resolver, host, network string) []string {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	types := []uint16{dns.TypeA, dns.TypeAAAA}
	switch network {
	case "tcp4", "udp4":
		types = types[:1]
	case "tcp6", "udp6":
		types = types[1:]
	}
	var ips []string
	for _, qt := range types {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(host), qt)
		q.RecursionDesired = true
		resp, err := r.Exchange(ctx, q)
		if err != nil || resp == nil || resp.Rcode != dns.RcodeSuccess {
			continue
		}
		for _, rr := range resp.Answer {
			switch v := rr.(type) {
			case *dns.A:
				ips = append(ips, v.A.String())
			case *dns.AAAA:
				ips = append(ips, v.AAAA.String())
			}
		}
	}
	return ips
}
