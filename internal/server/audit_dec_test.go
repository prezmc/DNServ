package server

import (
	"context"
	"testing"

	"github.com/miekg/dns"
)

// ANY over UDP gets an empty truncated answer (RFC 8482); over TCP it is
// answered as usual.
func TestAnyOverUDPTruncated(t *testing.T) {
	up := &fakeResolver{}
	s, addr := newTestServer(t, nil, up)
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeANY)
	r, _, err := (&dns.Client{Net: "udp"}).Exchange(m, addr)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Truncated || len(r.Answer) != 0 || up.calls.Load() != 0 {
		t.Fatalf("udp ANY: tc=%v answers=%d upstream calls=%d", r.Truncated, len(r.Answer), up.calls.Load())
	}
	_, tcp := s.Addrs()
	if r := query(t, tcp[0], "example.com", dns.TypeANY, "tcp"); r.Truncated || r.Rcode != dns.RcodeSuccess {
		t.Fatalf("tcp ANY: %v", r)
	}
}

// wrongAnswer answers a different name than it was asked.
type wrongAnswer struct{ fakeResolver }

func (w *wrongAnswer) Exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	w.calls.Add(1)
	r := new(dns.Msg)
	r.SetQuestion("bank.example.", dns.TypeA)
	r.Response, r.Id = true, q.Id
	return r, nil
}

// An upstream answer to another question isn't used or cached.
func TestUpstreamAnswerMustMatchQuestion(t *testing.T) {
	up := &wrongAnswer{}
	_, addr := newTestServer(t, nil, up)
	if r := query(t, addr, "example.com", dns.TypeA, "udp"); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("mismatched answer used: %v", r)
	}
	query(t, addr, "example.com", dns.TypeA, "udp")
	if n := up.calls.Load(); n != 2 {
		t.Fatalf("upstream calls = %d, want 2 (nothing cached)", n)
	}
	if !sameQuestion(&dns.Msg{}, new(dns.Msg).SetQuestion("x.", dns.TypeA)) {
		t.Fatal("an empty error answer should be accepted")
	}
}
