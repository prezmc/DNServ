package qexport

import (
	"bufio"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prezmc/dnserv/internal/querylog"
	"github.com/prezmc/dnserv/internal/store"
)

func entry(name, result string) querylog.Entry {
	return querylog.Entry{Time: time.Now(), Client: netip.MustParseAddr("192.168.1.20"), Name: name, Type: "A", Result: result, Rcode: "NOERROR", Duration: 0.5}
}

func newTest(t *testing.T) *Exporter {
	e := New(func() string { return "dns 1" }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(e.Close)
	return e
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestHTTPExport(t *testing.T) {
	var mu sync.Mutex
	var got []Record
	var auth, ctype string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		auth, ctype = r.Header.Get("X-Key"), r.Header.Get("Content-Type")
		sc := bufio.NewScanner(r.Body)
		for sc.Scan() {
			var rec Record
			if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
				t.Errorf("bad line %q", sc.Text())
			}
			got = append(got, rec)
		}
	}))
	defer srv.Close()
	e := newTest(t)
	e.Record(entry("before.example", querylog.Answered)) // not configured yet: ignored
	e.Set(&store.QueryExport{URL: srv.URL, Header: "X-Key", Token: "s3cret"})
	e.Record(entry("a.example", querylog.Answered))
	e.Record(entry("ads.example", querylog.Blocked))
	waitFor(t, "two records", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 2 })
	mu.Lock()
	if got[0].Name != "a.example" || got[0].Client != "192.168.1.20" || got[0].Node != "dns 1" || got[1].Result != "blocked" {
		t.Fatalf("records: %+v", got)
	}
	if auth != "s3cret" || ctype != "application/x-ndjson" {
		t.Fatalf("headers: %q %q", auth, ctype)
	}
	got = nil
	mu.Unlock()
	waitFor(t, "sent count", func() bool { s := e.Stats(); return s.Sent == 2 && !s.LastSent.IsZero() })

	// Blocked only.
	e.Set(&store.QueryExport{URL: srv.URL, Only: "blocked"})
	e.Record(entry("b.example", querylog.Answered))
	e.Record(entry("tracker.example", querylog.Blocked))
	waitFor(t, "the blocked record", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 1 })
	mu.Lock()
	if got[0].Name != "tracker.example" || auth != "" {
		t.Fatalf("blocked only: %+v auth %q", got, auth)
	}
	mu.Unlock()

	// A failing endpoint is counted and named.
	e.Set(&store.QueryExport{URL: srv.URL + "/missing-but-200"})
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusUnauthorized) })
	e.Record(entry("c.example", querylog.Answered))
	waitFor(t, "a failure", func() bool { return e.Stats().Failed == 1 })
	if !strings.Contains(e.Stats().LastError, "401") {
		t.Fatalf("last error %q", e.Stats().LastError)
	}
	if err := e.Test(&store.QueryExport{URL: srv.URL}); err == nil {
		t.Fatal("test against a failing endpoint should fail")
	}
}

func TestSyslogUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	e := newTest(t)
	e.Set(&store.QueryExport{Syslog: pc.LocalAddr().String()})
	e.Record(entry("a.example", querylog.Answered))
	e.Record(entry("ads.example", querylog.Blocked))
	buf := make([]byte, 4096)
	pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	var lines []string
	for range 2 {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(buf[:n]))
	}
	if !strings.HasPrefix(lines[0], "<134>1 ") || !strings.Contains(lines[0], " dns-1 dnserv - query - {") || !strings.Contains(lines[0], `"name":"a.example"`) {
		t.Fatalf("line 1: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "<133>1 ") { // blocked: notice
		t.Fatalf("line 2: %q", lines[1])
	}
}

func TestSyslogTCPFraming(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	msgs := make(chan string, 10)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		r := bufio.NewReader(c)
		for {
			n, err := r.ReadString(' ')
			if err != nil {
				return
			}
			size, _ := strconv.Atoi(strings.TrimSpace(n))
			b := make([]byte, size)
			if _, err := io.ReadFull(r, b); err != nil {
				return
			}
			msgs <- string(b)
		}
	}()
	e := newTest(t)
	e.Set(&store.QueryExport{Syslog: ln.Addr().String(), SyslogProto: "tcp"})
	for _, n := range []string{"a.example", "b.example", "c.example"} {
		e.Record(entry(n, querylog.Answered))
	}
	for _, want := range []string{"a.example", "b.example", "c.example"} {
		select {
		case m := <-msgs:
			if !strings.Contains(m, `"name":"`+want+`"`) || !strings.HasSuffix(m, "}") {
				t.Fatalf("message %q", m)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no message")
		}
	}
}

func TestQueueFullDrops(t *testing.T) {
	e := &Exporter{in: make(chan querylog.Entry, 1)}
	e.cfg.Store(&store.QueryExport{URL: "http://x"})
	e.Record(entry("a", querylog.Answered))
	e.Record(entry("b", querylog.Answered)) // queue full: dropped, not waited on
	if e.dropped.Load() != 1 {
		t.Fatalf("dropped = %d", e.dropped.Load())
	}
}

func TestRecordClientID(t *testing.T) {
	e := &Exporter{}
	q := entry("a.example", querylog.Answered)
	if r := e.record(q, "n1"); r.ClientID != "" {
		t.Fatalf("no ID: %+v", r)
	}
	q.ClientID = "kids-ipad"
	b, _ := json.Marshal(e.record(q, "n1"))
	if !strings.Contains(string(b), `"client_id":"kids-ipad"`) {
		t.Fatalf("record: %s", b)
	}
}
