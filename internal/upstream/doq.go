package upstream

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/url"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// --- DNS over QUIC (RFC 9250) ---

// doq keeps one QUIC connection to the server and sends each query on a
// new stream over it, so after the first query there is no handshake at
// all. A broken connection is replaced on the next query.
type doq struct {
	addr    string // host:port
	name    string // for the certificate
	boot    *Bootstrap
	timeout time.Duration
	tls     *tls.Config

	mu   sync.Mutex
	conn *quic.Conn
}

// doqClientIdle keeps the connection open between queries; servers close
// idle ones too, which the next query notices and redials.
var doqClientIdle = 30 * time.Second

func newDoQ(u *url.URL, boot *Bootstrap, timeout time.Duration) *doq {
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "853"
	}
	return &doq{
		addr: net.JoinHostPort(host, port), name: host, boot: boot, timeout: timeout,
		tls: &tls.Config{ServerName: host, NextProtos: []string{"doq"}, MinVersion: tls.VersionTLS13,
			ClientSessionCache: tls.NewLRUClientSessionCache(4)},
	}
}

func (d *doq) String() string { return "quic://" + d.addr }

// connection returns the open connection, dialing one if there is none
// or it has closed.
func (d *doq) connection(ctx context.Context) (*quic.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn != nil && d.conn.Context().Err() == nil {
		return d.conn, nil
	}
	host, port, err := net.SplitHostPort(d.addr)
	if err != nil {
		return nil, err
	}
	ips, err := d.boot.Resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	cfg := &quic.Config{MaxIdleTimeout: doqClientIdle, KeepAlivePeriod: 0}
	var errs []error
	for _, ip := range ips {
		c, err := quic.DialAddr(dctx, net.JoinHostPort(ip, port), d.tls, cfg)
		if err == nil {
			d.conn = c
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

// drop forgets c, if it is still the current connection.
func (d *doq) drop(c *quic.Conn) {
	d.mu.Lock()
	if d.conn == c {
		d.conn = nil
	}
	d.mu.Unlock()
	c.CloseWithError(0, "")
}

func (d *doq) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	// RFC 9250 4.2.1: the ID on the wire is 0; the stream pairs them.
	id := q.Id
	wire := q.Copy()
	wire.Id = 0
	packed, err := wire.Pack()
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 2+len(packed))
	binary.BigEndian.PutUint16(msg, uint16(len(packed)))
	copy(msg[2:], packed)

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		c, err := d.connection(ctx)
		if err != nil {
			return nil, err
		}
		resp, err := d.ask(ctx, c, msg)
		if err == nil {
			resp.Id = id
			return resp, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
		// The connection may have been closed by the server while idle:
		// redial once.
		d.drop(c)
	}
	return nil, lastErr
}

func (d *doq) ask(ctx context.Context, c *quic.Conn, msg []byte) (*dns.Msg, error) {
	st, err := c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(d.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	st.SetDeadline(deadline)
	if _, err := st.Write(msg); err != nil {
		st.CancelRead(0)
		return nil, err
	}
	// FIN after the query: the client sends nothing more on the stream.
	if err := st.Close(); err != nil {
		st.CancelRead(0)
		return nil, err
	}
	var n uint16
	if err := binary.Read(st, binary.BigEndian, &n); err != nil {
		st.CancelRead(0)
		return nil, err
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(st, buf); err != nil {
		st.CancelRead(0)
		return nil, err
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(buf); err != nil {
		return nil, err
	}
	return resp, nil
}
