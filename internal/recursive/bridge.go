package recursive

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Bridge is a loopback DNS server that the validating Unbound forwards
// to. It passes each query on, unchanged, through DNServ's own upstream
// servers (DoH, DoT, DoQ or plain), so Unbound checks signatures while the
// queries still leave over the encrypted path the owner picked.
type Bridge struct {
	target  atomic.Pointer[exBox]
	timeout time.Duration
	log     *slog.Logger

	mu      sync.Mutex
	servers []*dns.Server
	addr    string
}

type exBox struct{ ex Exchanger }

// NewBridge returns a bridge that sends queries to ex.
func NewBridge(ex Exchanger, timeout time.Duration, log *slog.Logger) *Bridge {
	b := &Bridge{timeout: max(timeout, time.Second), log: log}
	b.SetTarget(ex)
	return b
}

// SetTarget swaps where queries go, for upstream changes that keep the
// running Unbound.
func (b *Bridge) SetTarget(ex Exchanger) { b.target.Store(&exBox{ex}) }

// Addr is the address the bridge listens on.
func (b *Bridge) Addr() string { return b.addr }

// Start listens on 127.0.0.1:port over UDP and TCP.
func (b *Bridge) Start(port int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return err
	}
	b.addr = addr
	h := dns.HandlerFunc(b.serve)
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: h, UDPSize: dns.MaxMsgSize}, {Listener: ln, Handler: h}} {
		b.servers = append(b.servers, s)
		go func() {
			if err := s.ActivateAndServe(); err != nil {
				b.log.Debug("bridge stopped", "err", err)
			}
		}()
	}
	return nil
}

// Stop closes the listeners.
func (b *Bridge) Stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.servers {
		_ = s.Shutdown()
	}
	b.servers = nil
}

func (b *Bridge) serve(w dns.ResponseWriter, q *dns.Msg) {
	if len(q.Question) != 1 {
		fail(w, q, dns.RcodeFormatError)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), b.timeout)
	defer cancel()
	id := q.Id
	resp, err := b.target.Load().ex.Exchange(ctx, q)
	if err != nil || resp == nil {
		b.log.Debug("bridge: upstream failed", "name", q.Question[0].Name, "err", err)
		fail(w, q, dns.RcodeServerFailure)
		return
	}
	resp = resp.Copy()
	resp.Id = id
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := dns.MinMsgSize
		if o := q.IsEdns0(); o != nil {
			size = max(int(o.UDPSize()), dns.MinMsgSize)
		}
		resp.Truncate(size)
	}
	_ = w.WriteMsg(resp)
}

func fail(w dns.ResponseWriter, q *dns.Msg, rcode int) {
	m := new(dns.Msg)
	m.SetRcode(q, rcode)
	_ = w.WriteMsg(m)
}
