// Package qexport sends a copy of every query to a syslog server or an
// HTTP endpoint (Loki through an agent, Graylog, Splunk, Elastic, Vector,
// Fluent Bit...), off the query path: queries are queued and sent in the
// background, and if the queue is full they are counted and dropped,
// never waited on.
package qexport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prezmc/dnserv/internal/querylog"
	"github.com/prezmc/dnserv/internal/store"
)

const (
	queueSize = 16384
	// batchMax and batchEvery bound how many queries go in one POST and
	// how long one waits.
	batchMax    = 1000
	batchEvery  = 2 * time.Second
	sendTimeout = 10 * time.Second
)

// Record is one exported query.
type Record struct {
	Time     string  `json:"time"`
	Node     string  `json:"node"`
	Client   string  `json:"client"`
	ClientID string  `json:"client_id,omitempty"` // encrypted-DNS ID, when the device sent one
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Result   string  `json:"result"`
	Rcode    string  `json:"rcode"`
	Answers  int     `json:"answers"`
	Ms       float64 `json:"ms"`
	Rule     string  `json:"rule,omitempty"`
	List     string  `json:"list,omitempty"`
	Upstream string  `json:"upstream,omitempty"`
}

// Stats say how the export is going on this node.
type Stats struct {
	Sent      uint64    `json:"sent"`
	Dropped   uint64    `json:"dropped"`
	Failed    uint64    `json:"failed"`
	LastSent  time.Time `json:"last_sent,omitzero"`
	LastError string    `json:"last_error,omitempty"`
	ErrorAt   time.Time `json:"error_at,omitzero"`
}

// Exporter sends queries to the configured targets. The zero target sends
// nothing; Record then costs one atomic load.
type Exporter struct {
	node func() string // this node's name, which can change
	log  *slog.Logger
	in   chan querylog.Entry
	cfg  atomic.Pointer[store.QueryExport]
	http *http.Client

	sent, dropped, failed atomic.Uint64
	mu                    sync.Mutex
	lastSent, errAt       time.Time
	lastErr               string

	// syslog connection, owned by the run loop.
	sysConn net.Conn
	sysAddr string

	stop chan struct{}
	done chan struct{}
}

// New starts an exporter for this node; node returns its name.
func New(node func() string, log *slog.Logger) *Exporter {
	e := &Exporter{
		node: node, log: log, in: make(chan querylog.Entry, queueSize),
		http: &http.Client{Timeout: sendTimeout},
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	go e.run()
	return e
}

// hostname is the syslog HOSTNAME field: the node's name (the
// container's own hostname is usually a container ID).
func hostname(node string) string {
	host := strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return '-'
		}
		return r
	}, node)
	if host == "" {
		host, _ = os.Hostname()
	}
	if host == "" {
		host = "-"
	}
	return host
}

// Set changes where queries go (nil or empty: nowhere).
func (e *Exporter) Set(c *store.QueryExport) {
	if !c.On() {
		e.cfg.Store(nil)
		return
	}
	cp := *c
	e.cfg.Store(&cp)
}

// Record queues a query. It never blocks.
func (e *Exporter) Record(q querylog.Entry) {
	c := e.cfg.Load()
	if c == nil || (c.Only == "blocked" && q.Result != querylog.Blocked) {
		return
	}
	q.Answer = nil // not exported; let it go
	select {
	case e.in <- q:
	default:
		e.dropped.Add(1)
	}
}

// Stats returns this node's counters.
func (e *Exporter) Stats() Stats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return Stats{Sent: e.sent.Load(), Dropped: e.dropped.Load(), Failed: e.failed.Load(),
		LastSent: e.lastSent, LastError: e.lastErr, ErrorAt: e.errAt}
}

// Close sends what is queued (briefly) and stops.
func (e *Exporter) Close() {
	close(e.stop)
	<-e.done
}

func (e *Exporter) run() {
	defer close(e.done)
	t := time.NewTicker(batchEvery)
	defer t.Stop()
	batch := make([]querylog.Entry, 0, batchMax)
	flush := func() {
		if len(batch) > 0 {
			e.send(batch)
			batch = batch[:0]
		}
	}
	for {
		select {
		case q := <-e.in:
			batch = append(batch, q)
			if len(batch) >= batchMax {
				flush()
			}
		case <-t.C:
			flush()
		case <-e.stop:
		drain:
			for {
				select {
				case q := <-e.in:
					batch = append(batch, q)
				default:
					break drain
				}
			}
			flush()
			if e.sysConn != nil {
				e.sysConn.Close()
			}
			return
		}
	}
}

func (e *Exporter) record(q querylog.Entry, node string) Record {
	r := Record{Time: q.Time.UTC().Format(time.RFC3339Nano), Node: node, Name: q.Name, Type: q.Type,
		Result: q.Result, Rcode: q.Rcode, Answers: q.Answers, Ms: q.Duration, Rule: q.Rule, List: q.List, Upstream: q.Upstream, ClientID: q.ClientID}
	if q.Client.IsValid() {
		r.Client = q.Client.String()
	}
	return r
}

func (e *Exporter) send(batch []querylog.Entry) {
	c := e.cfg.Load()
	if c == nil {
		if e.sysConn != nil {
			e.sysConn.Close()
			e.sysConn = nil
		}
		return
	}
	node := e.node()
	recs := make([]Record, len(batch))
	for i, q := range batch {
		recs[i] = e.record(q, node)
	}
	ok := true
	if c.Syslog != "" {
		if err := e.sendSyslog(c, recs); err != nil {
			e.fail("syslog: " + err.Error())
			ok = false
		}
	} else if e.sysConn != nil {
		e.sysConn.Close()
		e.sysConn = nil
	}
	if c.URL != "" {
		if err := e.sendHTTP(c, recs); err != nil {
			e.fail(err.Error())
			ok = false
		}
	}
	if ok {
		e.sent.Add(uint64(len(recs)))
		e.mu.Lock()
		e.lastSent = time.Now()
		e.mu.Unlock()
	} else {
		e.failed.Add(uint64(len(recs)))
	}
}

func (e *Exporter) fail(msg string) {
	e.mu.Lock()
	first := e.lastErr != msg
	e.lastErr, e.errAt = msg, time.Now()
	e.mu.Unlock()
	if first {
		e.log.Warn("query export failed", "err", msg)
	}
}

// sendHTTP POSTs the batch as JSON lines.
func (e *Exporter) sendHTTP(c *store.QueryExport, recs []Record) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, r := range recs {
		enc.Encode(r)
	}
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("User-Agent", "DNServ")
	if c.Token != "" {
		h := c.Header
		if h == "" {
			h = "Authorization"
		}
		req.Header.Set(h, c.Token)
	}
	resp, err := e.http.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s answered %s", c.URL, resp.Status)
	}
	return nil
}

// sendSyslog writes one RFC 5424 message per query: facility local0,
// severity info (notice for blocked), app "dnserv", msgid "query", the
// query as JSON. Over TCP, messages are framed by length (RFC 6587).
func (e *Exporter) sendSyslog(c *store.QueryExport, recs []Record) error {
	proto := c.SyslogProto
	if proto == "" {
		proto = "udp"
	}
	addr := proto + "://" + c.Syslog
	if e.sysConn != nil && e.sysAddr != addr {
		e.sysConn.Close()
		e.sysConn = nil
	}
	for attempt := 0; attempt < 2; attempt++ {
		if e.sysConn == nil {
			conn, err := dialSyslog(proto, c.Syslog)
			if err != nil {
				return err
			}
			e.sysConn, e.sysAddr = conn, addr
		}
		err := e.writeSyslog(proto, hostname(recs[0].Node), recs)
		if err == nil {
			return nil
		}
		// A TCP server may have closed an idle connection: redial once.
		e.sysConn.Close()
		e.sysConn = nil
		if attempt == 1 {
			return err
		}
	}
	return nil
}

func (e *Exporter) writeSyslog(proto, host string, recs []Record) error {
	e.sysConn.SetWriteDeadline(time.Now().Add(sendTimeout))
	w := bufio.NewWriterSize(e.sysConn, 64<<10)
	for _, r := range recs {
		msg := syslogLine(host, r)
		if proto != "udp" { // TCP and TLS: octet counting (RFC 6587, 5425)
			w.WriteString(strconv.Itoa(len(msg)))
			w.WriteByte(' ')
			w.Write(msg)
			continue
		}
		// UDP: one datagram per message.
		if err := w.Flush(); err != nil {
			return err
		}
		if _, err := e.sysConn.Write(msg); err != nil {
			return err
		}
	}
	return w.Flush()
}

// syslogTLS is the TLS setup for syslog over TLS; tests swap in their
// own roots.
var syslogTLS = &tls.Config{MinVersion: tls.VersionTLS12}

// dialSyslog connects to a syslog server over udp, tcp or tls. Over TLS
// the server's certificate must be valid for the name or address given.
func dialSyslog(proto, addr string) (net.Conn, error) {
	if proto != "tls" {
		return net.DialTimeout(proto, addr, sendTimeout)
	}
	host, _, _ := net.SplitHostPort(addr)
	cfg := syslogTLS.Clone()
	cfg.ServerName = host
	return tls.DialWithDialer(&net.Dialer{Timeout: sendTimeout}, "tcp", addr, cfg)
}

// syslogLine formats one RFC 5424 message.
func syslogLine(host string, r Record) []byte {
	pri := 16*8 + 6 // local0.info
	if r.Result == querylog.Blocked {
		pri = 16*8 + 5 // local0.notice
	}
	body, _ := json.Marshal(r)
	return fmt.Appendf(nil, "<%d>1 %s %s dnserv - query - %s", pri, r.Time, host, body)
}

// Test sends one made-up query to c's targets now, on its own connection,
// and says what went wrong, if anything.
func (e *Exporter) Test(c *store.QueryExport) error {
	node := e.node()
	r := Record{Time: time.Now().UTC().Format(time.RFC3339Nano), Node: node, Client: "192.0.2.1", Name: "test.dnserv.invalid",
		Type: "A", Result: querylog.Answered, Rcode: "NOERROR"}
	if c.Syslog != "" {
		proto := c.SyslogProto
		if proto == "" {
			proto = "udp"
		}
		conn, err := dialSyslog(proto, c.Syslog)
		if err != nil {
			return fmt.Errorf("syslog: %w", err)
		}
		msg := syslogLine(hostname(node), r)
		if proto != "udp" {
			msg = append([]byte(strconv.Itoa(len(msg))+" "), msg...)
		}
		conn.SetWriteDeadline(time.Now().Add(sendTimeout))
		_, err = conn.Write(msg)
		conn.Close()
		if err != nil {
			return fmt.Errorf("syslog: %w", err)
		}
	}
	if c.URL != "" {
		if err := e.sendHTTP(c, []Record{r}); err != nil {
			return err
		}
	}
	return nil
}
