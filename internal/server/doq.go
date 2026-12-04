package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// DoQ (RFC 9250): each query is sent on its own QUIC stream, as a 2-byte
// length and the message, and the answer comes back on the same stream.

const (
	// doqIdle closes a connection with no streams for this long.
	doqIdle = 30 * time.Second
	// doqStreams is how many queries one connection may have in flight.
	doqStreams = 100
	// doqStreamTimeout bounds reading a query and writing its answer.
	doqStreamTimeout = 10 * time.Second
	// RFC 9250 error codes.
	doqNoError       = 0x0
	doqProtocolError = 0x2
)

// startDoQ serves DNS over QUIC on addr.
func (s *Server) startDoQ(addr string, base *tls.Config) error {
	tc := base.Clone()
	tc.NextProtos = []string{"doq"}
	tc.MinVersion = tls.VersionTLS13 // QUIC needs TLS 1.3
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("listen DoQ %s: %w", addr, err)
	}
	ln, err := (&quic.Transport{Conn: udp}).Listen(tc, &quic.Config{
		MaxIdleTimeout:        doqIdle,
		MaxIncomingStreams:    doqStreams,
		MaxIncomingUniStreams: -1,
		Allow0RTT:             false, // replayable; not worth it for DNS
	})
	if err != nil {
		udp.Close()
		return fmt.Errorf("listen DoQ %s: %w", addr, err)
	}
	s.mu.Lock()
	s.quic = append(s.quic, ln)
	s.mu.Unlock()
	s.log.Info("dns over quic listening", "addr", ln.Addr())
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return // closed
			}
			go s.serveDoQConn(conn)
		}
	}()
	return nil
}

// QUICAddrs returns the bound DoQ addresses.
func (s *Server) QUICAddrs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, ln := range s.quic {
		out = append(out, ln.Addr().String())
	}
	return out
}

func (s *Server) serveDoQConn(conn *quic.Conn) {
	client := netip.Addr{}
	if ap, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil {
		client = ap.Addr().Unmap()
	}
	// A device's encrypted-DNS ID, from the name it connected to, as
	// for DNS over TLS.
	id := s.idFromSNI(conn.ConnectionState().TLS.ServerName)
	for {
		st, err := conn.AcceptStream(context.Background())
		if err != nil {
			return // closed or idle
		}
		go func() {
			if err := s.serveDoQStream(st, client, id); err != nil {
				s.log.Debug("doq stream", "err", err)
				st.CancelRead(doqProtocolError)
				st.CancelWrite(doqProtocolError)
			}
		}()
	}
}

func (s *Server) serveDoQStream(st *quic.Stream, client netip.Addr, id string) error {
	st.SetDeadline(time.Now().Add(doqStreamTimeout))
	var n uint16
	if err := binary.Read(st, binary.BigEndian, &n); err != nil {
		return err
	}
	if n < 12 {
		return errors.New("short message")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(st, buf); err != nil {
		return err
	}
	req := new(dns.Msg)
	if err := req.Unpack(buf); err != nil {
		return err
	}
	// RFC 9250 4.2.1: the ID must be 0, as the stream already pairs the
	// query and answer.
	if req.Id != 0 {
		return errors.New("message id not 0")
	}
	resp := s.HandleClient(req, client, id, false)
	if resp == nil { // rate limited: drop, as on UDP
		st.CancelRead(doqNoError)
		st.CancelWrite(doqNoError)
		return nil
	}
	out, err := resp.Pack()
	if err != nil {
		return err
	}
	msg := make([]byte, 2+len(out))
	binary.BigEndian.PutUint16(msg, uint16(len(out)))
	copy(msg[2:], out)
	if _, err := st.Write(msg); err != nil {
		return err
	}
	return st.Close() // FIN: the answer is complete
}
