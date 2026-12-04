package recursive

import (
	"context"
	"crypto"
	"log/slog"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestConfigForwardMode(t *testing.T) {
	conf, err := Config(Options{Dir: "/data/unbound-validate", Port: 5336, ForwardTo: "127.0.0.1:5337"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"forward-zone:\n    name: \".\"\n    forward-addr: 127.0.0.1@5337",
		"do-not-query-localhost: no", "use-caps-for-id: no",
		"module-config: \"validator iterator\"", "harden-dnssec-stripped: yes",
		"auto-trust-anchor-file:",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("config missing %q:\n%s", want, conf)
		}
	}
	// Forward mode keeps today's behaviour for private answers.
	for _, not := range []string{"private-address:", "do-not-query-localhost: yes", "use-caps-for-id: yes"} {
		if strings.Contains(conf, not) {
			t.Errorf("forward config should not have %q", not)
		}
	}
	conf, _ = Config(Options{Dir: "/d", Port: 1, TrustAnchors: []string{"x. DS 1 13 2 AA"}})
	if !strings.Contains(conf, `trust-anchor: "x. DS 1 13 2 AA"`) || strings.Contains(conf, "auto-trust-anchor-file") {
		t.Errorf("custom trust anchor not used:\n%s", conf)
	}
}

// signedZone is a tiny DNSSEC-signed zone served from memory, standing in
// for an upstream DNS server that returns signatures.
type signedZone struct {
	origin string
	key    *dns.DNSKEY
	priv   crypto.Signer
	rrs    map[string][]dns.RR // name/type -> RRset with its RRSIG
	asked  atomic.Int64
}

func newSignedZone(t *testing.T, origin string) *signedZone {
	t.Helper()
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: origin, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	z := &signedZone{origin: origin, key: k, priv: priv.(crypto.Signer), rrs: map[string][]dns.RR{}}
	z.add(t, k)
	z.add(t, mustRR(t, origin+" 300 IN SOA ns."+origin+" host."+origin+" 1 3600 600 86400 300"))
	z.add(t, mustRR(t, origin+" 300 IN NS ns."+origin))
	return z
}

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return rr
}

func (z *signedZone) sign(t *testing.T, set []dns.RR) *dns.RRSIG {
	t.Helper()
	h := set[0].Header()
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: h.Ttl},
		TypeCovered: h.Rrtype, Algorithm: z.key.Algorithm, Labels: uint8(dns.CountLabel(h.Name)),
		OrigTtl: h.Ttl, Expiration: uint32(time.Now().Add(24 * time.Hour).Unix()),
		Inception: uint32(time.Now().Add(-time.Hour).Unix()), KeyTag: z.key.KeyTag(), SignerName: z.origin}
	if err := sig.Sign(z.priv, set); err != nil {
		t.Fatal(err)
	}
	return sig
}

// add signs rr as its own RRset and serves it.
func (z *signedZone) add(t *testing.T, rr dns.RR) {
	z.addSigned(t, rr, rr)
}

// addSigned serves rr with the signature made over signedAs, so passing a
// different record gives an answer whose signature doesn't match.
func (z *signedZone) addSigned(t *testing.T, rr, signedAs dns.RR) {
	t.Helper()
	k := strings.ToLower(rr.Header().Name) + "/" + dns.TypeToString[rr.Header().Rrtype]
	z.rrs[k] = []dns.RR{rr, z.sign(t, []dns.RR{signedAs})}
}

func (z *signedZone) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	z.asked.Add(1)
	m := new(dns.Msg)
	m.SetReply(q)
	m.RecursionAvailable = true
	qq := q.Question[0]
	if set, ok := z.rrs[strings.ToLower(qq.Name)+"/"+dns.TypeToString[qq.Qtype]]; ok {
		m.Answer = append(m.Answer, set...)
	} else {
		m.Rcode = dns.RcodeRefused
	}
	if o := q.IsEdns0(); o != nil {
		m.SetEdns0(1232, o.Do())
	}
	return m, nil
}

// TestValidatingForwarder runs the real Unbound as a validating forwarder
// behind the bridge: a correctly signed answer comes back with the AD
// flag, and an answer whose signature doesn't match is refused with
// SERVFAIL even though the upstream server returned it.
func TestValidatingForwarder(t *testing.T) {
	if _, err := exec.LookPath("unbound"); err != nil {
		t.Skip("unbound not installed")
	}
	const origin = "dnssec.example."
	z := newSignedZone(t, origin)
	z.add(t, mustRR(t, "good."+origin+" 300 IN A 192.0.2.10"))
	z.addSigned(t, mustRR(t, "bad."+origin+" 300 IN A 192.0.2.66"), mustRR(t, "bad."+origin+" 300 IN A 192.0.2.11"))

	logger := slog.New(slog.NewTextHandler(testWriter{t}, nil))
	b := NewBridge(z, 2*time.Second, logger)
	if err := b.Start(freePort(t)); err != nil {
		t.Fatal(err)
	}
	defer b.Stop()

	u := New(Options{
		Binary: "unbound", Dir: filepath.Join(t.TempDir(), "unbound"), Port: freePort(t), CacheMB: 16,
		ForwardTo: b.Addr(), TrustAnchors: []string{z.key.ToDS(dns.SHA256).String()},
	}, logger)
	path, err := u.Prepare()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { u.Run(ctx, path); close(done) }()
	defer func() { cancel(); <-done }()
	wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
	defer wcancel()
	if err := u.WaitReady(wctx); err != nil {
		t.Fatal(err)
	}

	ask := func(name string) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		m.SetEdns0(1232, true)
		c := &dns.Client{Timeout: 5 * time.Second}
		r, _, err := c.Exchange(m, u.Addr())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := ask("good." + origin)
	if r.Rcode != dns.RcodeSuccess || !r.AuthenticatedData || len(r.Answer) == 0 {
		t.Fatalf("signed answer: want NOERROR with AD, got %s", r)
	}
	if a, ok := r.Answer[0].(*dns.A); !ok || !a.A.Equal(net.ParseIP("192.0.2.10")) {
		t.Fatalf("wrong answer %v", r.Answer)
	}
	if r := ask("bad." + origin); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("tampered answer: want SERVFAIL, got %s", r)
	}
	if z.asked.Load() == 0 {
		t.Fatal("queries did not go through the bridge")
	}

	// Swapping the target keeps the running Unbound.
	z2 := newSignedZone(t, origin)
	b.SetTarget(z2)
	if r := ask("good." + origin); r.Rcode != dns.RcodeSuccess {
		t.Fatalf("cached answer lost after target swap: %s", r)
	}
}
