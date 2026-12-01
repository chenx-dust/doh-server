package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func makeAResp(name string, ttl uint32, ip string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	m.Response = true
	m.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{
				Name:   name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    ttl,
			},
			A: net.ParseIP(ip).To4(),
		},
	}
	return m
}

func makeSOAResp(name string, rcode int, hdrTTL, minTTL uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	m.Response = true
	m.Rcode = rcode
	m.Ns = []dns.RR{
		&dns.SOA{
			Hdr: dns.RR_Header{
				Name:   "example.com.",
				Rrtype: dns.TypeSOA,
				Class:  dns.ClassINET,
				Ttl:    hdrTTL,
			},
			Ns:      "ns1.example.com.",
			Mbox:    "hostmaster.example.com.",
			Serial:  1,
			Refresh: 3600,
			Retry:   600,
			Expire:  86400,
			Minttl:  minTTL,
		},
	}
	return m
}

func TestCachePositiveTTLAndExpiration(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := newDNSCache(CacheConfig{Size: 10})
	c.now = func() time.Time { return now }

	key := cacheKey{upstream: "u1", name: "example.com.", qtype: dns.TypeA, qclass: dns.ClassINET}
	resp := makeAResp("example.com.", 60, "1.2.3.4")
	resp.Ns = []dns.RR{
		&dns.NS{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 120},
			Ns:  "ns1.example.com.",
		},
	}
	c.Set(key, resp)

	// Immediately available with original TTL.
	got, ok := c.Get(key)
	if !ok {
		t.Fatal("expected cache hit at t=0")
	}
	if got.Answer[0].Header().Ttl != 60 || got.Ns[0].Header().Ttl != 120 {
		t.Fatalf("unexpected TTLs at t=0: answer=%d ns=%d", got.Answer[0].Header().Ttl, got.Ns[0].Header().Ttl)
	}

	// After 25s, TTLs are decremented by 25s.
	now = now.Add(25 * time.Second)
	got, ok = c.Get(key)
	if !ok {
		t.Fatal("expected cache hit at t=25s")
	}
	if got.Answer[0].Header().Ttl != 35 || got.Ns[0].Header().Ttl != 95 {
		t.Fatalf("unexpected TTLs at t=25s: answer=%d ns=%d", got.Answer[0].Header().Ttl, got.Ns[0].Header().Ttl)
	}

	// At exact expiration (t=60s), entry must expire.
	now = now.Add(35 * time.Second)
	if _, ok := c.Get(key); ok {
		t.Fatal("expected cache miss at expiration t=60s")
	}
}

func TestCachePreservesOPTHeaderTTL(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := newDNSCache(CacheConfig{Size: 10})
	c.now = func() time.Time { return now }

	key := cacheKey{upstream: "u1", name: "example.com.", qtype: dns.TypeA, qclass: dns.ClassINET, do: true}
	resp := makeAResp("example.com.", 60, "1.2.3.4")
	resp.SetEdns0(4096, true) // Sets OPT Ttl flags (DO bit = 0x8000)
	optTTL := resp.IsEdns0().Hdr.Ttl

	c.Set(key, resp)
	now = now.Add(15 * time.Second)

	got, ok := c.Get(key)
	if !ok {
		t.Fatal("expected cache hit")
	}
	if got.Answer[0].Header().Ttl != 45 {
		t.Fatalf("expected answer TTL=45, got %d", got.Answer[0].Header().Ttl)
	}
	opt := got.IsEdns0()
	if opt == nil || opt.Hdr.Ttl != optTTL || !opt.Do() {
		t.Fatalf("OPT record modified: got=%v wantTtl=%d", opt, optTTL)
	}
}

func TestCacheNegativeCaching(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := newDNSCache(CacheConfig{Size: 10})
	c.now = func() time.Time { return now }

	// NXDOMAIN: min(SOA.Hdr.Ttl=100, SOA.Minttl=30) = 30s
	nxKey := cacheKey{upstream: "u1", name: "missing.example.com.", qtype: dns.TypeA, qclass: dns.ClassINET}
	c.Set(nxKey, makeSOAResp("missing.example.com.", dns.RcodeNameError, 100, 30))

	now = now.Add(20 * time.Second)
	got, ok := c.Get(nxKey)
	if !ok || got.Rcode != dns.RcodeNameError {
		t.Fatalf("expected NXDOMAIN cache hit at t=20s, ok=%v", ok)
	}
	if got.Ns[0].Header().Ttl != 80 {
		t.Fatalf("expected SOA header TTL=80, got %d", got.Ns[0].Header().Ttl)
	}
	now = now.Add(10 * time.Second)
	if _, ok := c.Get(nxKey); ok {
		t.Fatal("expected NXDOMAIN entry to expire at t=30s")
	}

	// NODATA (NOERROR with empty Answer): min(SOA.Hdr.Ttl=15, SOA.Minttl=60) = 15s
	nodataKey := cacheKey{upstream: "u1", name: "empty.example.com.", qtype: dns.TypeAAAA, qclass: dns.ClassINET}
	c.Set(nodataKey, makeSOAResp("empty.example.com.", dns.RcodeSuccess, 15, 60))
	if _, ok := c.Get(nodataKey); !ok {
		t.Fatal("expected NODATA cache hit")
	}
	now = now.Add(15 * time.Second)
	if _, ok := c.Get(nodataKey); ok {
		t.Fatal("expected NODATA entry to expire at +15s")
	}

	// NXDOMAIN without SOA must not be cached.
	noSOAKey := cacheKey{upstream: "u1", name: "nosoa.example.com.", qtype: dns.TypeA, qclass: dns.ClassINET}
	noSOA := new(dns.Msg)
	noSOA.SetQuestion("nosoa.example.com.", dns.TypeA)
	noSOA.Response = true
	noSOA.Rcode = dns.RcodeNameError
	c.Set(noSOAKey, noSOA)
	if _, ok := c.Get(noSOAKey); ok {
		t.Fatal("did not expect NXDOMAIN without SOA to be cached")
	}
}

func TestCacheSkipsNonCacheableResponses(t *testing.T) {
	c := newDNSCache(CacheConfig{Size: 10, MinTTL: 30 * time.Second})

	cases := []struct {
		name string
		msg  *dns.Msg
	}{
		{
			name: "servfail",
			msg: func() *dns.Msg {
				m := makeAResp("a.example.", 60, "1.1.1.1")
				m.Rcode = dns.RcodeServerFailure
				return m
			}(),
		},
		{
			name: "refused",
			msg: func() *dns.Msg {
				m := makeAResp("b.example.", 60, "1.1.1.1")
				m.Rcode = dns.RcodeRefused
				return m
			}(),
		},
		{
			name: "truncated",
			msg: func() *dns.Msg {
				m := makeAResp("c.example.", 60, "1.1.1.1")
				m.Truncated = true
				return m
			}(),
		},
		{
			name: "zero_ttl",
			msg:  makeAResp("d.example.", 0, "1.1.1.1"),
		},
	}

	for _, tc := range cases {
		key := cacheKey{upstream: "u1", name: tc.name + ".", qtype: dns.TypeA, qclass: dns.ClassINET}
		c.Set(key, tc.msg)
		if _, ok := c.Get(key); ok {
			t.Errorf("%s: expected response not to be cached", tc.name)
		}
	}
}

func TestCacheMinMaxTTLClamping(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := newDNSCache(CacheConfig{
		Size:   10,
		MinTTL: 30 * time.Second,
		MaxTTL: 120 * time.Second,
	})
	c.now = func() time.Time { return now }

	// Low TTL (5s) clamped up to MinTTL (30s).
	lowKey := cacheKey{upstream: "u1", name: "low.example.", qtype: dns.TypeA, qclass: dns.ClassINET}
	c.Set(lowKey, makeAResp("low.example.", 5, "1.1.1.1"))

	now = now.Add(10 * time.Second)
	got, ok := c.Get(lowKey)
	if !ok {
		t.Fatal("expected hit on MinTTL-clamped entry at t=10s")
	}
	if got.Answer[0].Header().Ttl != 20 {
		t.Fatalf("expected remaining TTL=20 when elapsed > original TTL, got %d", got.Answer[0].Header().Ttl)
	}
	now = now.Add(20 * time.Second)
	if _, ok := c.Get(lowKey); ok {
		t.Fatal("expected MinTTL-clamped entry to expire at t=30s")
	}

	// High TTL (600s) clamped down to MaxTTL (120s).
	highKey := cacheKey{upstream: "u1", name: "high.example.", qtype: dns.TypeA, qclass: dns.ClassINET}
	c.Set(highKey, makeAResp("high.example.", 600, "2.2.2.2"))
	now = now.Add(119 * time.Second)
	if _, ok := c.Get(highKey); !ok {
		t.Fatal("expected hit on MaxTTL-clamped entry before 120s")
	}
	now = now.Add(1 * time.Second)
	if _, ok := c.Get(highKey); ok {
		t.Fatal("expected MaxTTL-clamped entry to expire at 120s")
	}
}

func TestCacheLRUEvictionAndIsolation(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := newDNSCache(CacheConfig{Size: 2})
	c.now = func() time.Time { return now }

	k1 := cacheKey{upstream: "u1", name: "one.example.", qtype: dns.TypeA, qclass: dns.ClassINET}
	k2 := cacheKey{upstream: "u1", name: "two.example.", qtype: dns.TypeA, qclass: dns.ClassINET}
	k3 := cacheKey{upstream: "u1", name: "three.example.", qtype: dns.TypeA, qclass: dns.ClassINET}

	c.Set(k1, makeAResp("one.example.", 60, "1.1.1.1"))
	c.Set(k2, makeAResp("two.example.", 60, "2.2.2.2"))

	// Access k1 so k2 becomes least recently used.
	got1, ok := c.Get(k1)
	if !ok {
		t.Fatal("expected hit for k1")
	}
	// Mutate returned message and verify cached copy is unaffected.
	got1.Answer[0].(*dns.A).A = net.ParseIP("9.9.9.9").To4()
	got1.Answer[0].Header().Ttl = 1

	// Inserting k3 should evict k2, keeping k1.
	c.Set(k3, makeAResp("three.example.", 60, "3.3.3.3"))

	if _, ok := c.Get(k2); ok {
		t.Fatal("expected k2 to be evicted")
	}
	got1Again, ok := c.Get(k1)
	if !ok {
		t.Fatal("expected k1 to remain in cache")
	}
	if got1Again.Answer[0].(*dns.A).A.String() != "1.1.1.1" || got1Again.Answer[0].Header().Ttl != 60 {
		t.Fatalf("cached message was mutated: ip=%s ttl=%d",
			got1Again.Answer[0].(*dns.A).A, got1Again.Answer[0].Header().Ttl)
	}
}

type countingUpstream struct {
	name  string
	calls atomic.Int32
	fn    func(ctx context.Context, m *dns.Msg) (*dns.Msg, error)
}

func (f *countingUpstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	f.calls.Add(1)
	return f.fn(ctx, m)
}

func (f *countingUpstream) String() string { return f.name }

func TestServerResolveCacheIntegration(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	upMain := &countingUpstream{
		name: "udp://main:53",
		fn: func(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
			q := m.Question[0]
			resp := makeAResp(q.Name, 60, "10.0.0.1")
			if q.Qtype == dns.TypeAAAA {
				resp = makeSOAResp(q.Name, dns.RcodeSuccess, 60, 60)
			}
			if opt := m.IsEdns0(); opt != nil && opt.Do() {
				resp.SetEdns0(4096, true)
			}
			return resp, nil
		},
	}
	upAlt := &countingUpstream{
		name: "udp://alt:53",
		fn: func(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
			return makeAResp(m.Question[0].Name, 60, "10.0.0.2"), nil
		},
	}

	cfg := &Config{
		Default: "main",
		Cache:   CacheConfig{Size: 64},
		Rules: []Rule{
			{Domain: "old.example.net.", Remap: "example.org."},
			{Domain: "alt.example.net.", Upstream: "alt"},
		},
	}
	srv := &Server{
		cfg: cfg,
		upstreams: map[string]Upstream{
			"main": upMain,
			"alt":  upAlt,
		},
		cache: newDNSCache(cfg.Cache),
	}
	srv.cache.now = func() time.Time { return now }

	// 1. Repeated identical query hits cache and preserves request Id & decrements TTL.
	q1 := new(dns.Msg)
	q1.SetQuestion("www.example.com.", dns.TypeA)
	q1.Id = 101
	r1 := srv.Resolve(context.Background(), q1)
	if r1.Id != 101 || r1.Answer[0].Header().Ttl != 60 || upMain.calls.Load() != 1 {
		t.Fatalf("unexpected miss response: id=%d ttl=%d calls=%d", r1.Id, r1.Answer[0].Header().Ttl, upMain.calls.Load())
	}

	now = now.Add(12 * time.Second)
	q2 := new(dns.Msg)
	q2.SetQuestion("WWW.EXAMPLE.COM.", dns.TypeA)
	q2.Id = 202
	r2 := srv.Resolve(context.Background(), q2)
	if r2.Id != 202 || r2.Answer[0].Header().Ttl != 48 || upMain.calls.Load() != 1 {
		t.Fatalf("expected cache hit: id=%d ttl=%d calls=%d", r2.Id, r2.Answer[0].Header().Ttl, upMain.calls.Load())
	}
	if r2.Question[0].Name != "WWW.EXAMPLE.COM." {
		t.Fatalf("expected original question preserved, got %q", r2.Question[0].Name)
	}

	// 2. Different Qtype, CD, DO, and upstream do not share entries.
	qAAAA := new(dns.Msg)
	qAAAA.SetQuestion("www.example.com.", dns.TypeAAAA)
	srv.Resolve(context.Background(), qAAAA)
	if upMain.calls.Load() != 2 {
		t.Fatalf("expected AAAA query to miss cache, calls=%d", upMain.calls.Load())
	}

	qCD := new(dns.Msg)
	qCD.SetQuestion("www.example.com.", dns.TypeA)
	qCD.CheckingDisabled = true
	srv.Resolve(context.Background(), qCD)
	if upMain.calls.Load() != 3 {
		t.Fatalf("expected CD=true query to miss cache, calls=%d", upMain.calls.Load())
	}

	qDO := new(dns.Msg)
	qDO.SetQuestion("www.example.com.", dns.TypeA)
	qDO.SetEdns0(4096, true)
	srv.Resolve(context.Background(), qDO)
	if upMain.calls.Load() != 4 {
		t.Fatalf("expected DO=true query to miss cache, calls=%d", upMain.calls.Load())
	}

	qAlt := new(dns.Msg)
	qAlt.SetQuestion("alt.example.net.", dns.TypeA)
	rAlt := srv.Resolve(context.Background(), qAlt)
	if upAlt.calls.Load() != 1 || rAlt.Answer[0].(*dns.A).A.String() != "10.0.0.2" {
		t.Fatalf("expected alt upstream call, calls=%d", upAlt.calls.Load())
	}

	// 3. Remap: old.example.net -> example.org caches under target name and rewrites back.
	qRemap := new(dns.Msg)
	qRemap.SetQuestion("old.example.net.", dns.TypeA)
	qRemap.Id = 301
	rRemap1 := srv.Resolve(context.Background(), qRemap)
	if rRemap1.Answer[0].Header().Name != "old.example.net." || upMain.calls.Load() != 5 {
		t.Fatalf("unexpected remap miss: owner=%q calls=%d", rRemap1.Answer[0].Header().Name, upMain.calls.Load())
	}

	// Hit on remapped domain still rewrites owner back to old.example.net.
	qRemap.Id = 302
	rRemap2 := srv.Resolve(context.Background(), qRemap)
	if rRemap2.Id != 302 || rRemap2.Answer[0].Header().Name != "old.example.net." || upMain.calls.Load() != 5 {
		t.Fatalf("unexpected remap hit: id=%d owner=%q calls=%d", rRemap2.Id, rRemap2.Answer[0].Header().Name, upMain.calls.Load())
	}

	// Querying example.org directly hits the same cache entry with owner example.org.
	qTarget := new(dns.Msg)
	qTarget.SetQuestion("example.org.", dns.TypeA)
	rTarget := srv.Resolve(context.Background(), qTarget)
	if rTarget.Answer[0].Header().Name != "example.org." || upMain.calls.Load() != 5 {
		t.Fatalf("expected direct target query to hit shared cache with target owner, owner=%q calls=%d",
			rTarget.Answer[0].Header().Name, upMain.calls.Load())
	}

	// 4. Concurrent queries run cleanly.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			q := new(dns.Msg)
			q.SetQuestion("www.example.com.", dns.TypeA)
			q.Id = id
			r := srv.Resolve(context.Background(), q)
			if r.Id != id || len(r.Answer) != 1 {
				t.Errorf("concurrent resolve failed: id=%d got=%d", id, r.Id)
			}
		}(uint16(400 + i))
	}
	wg.Wait()
	if upMain.calls.Load() != 5 {
		t.Fatalf("expected concurrent hits without extra upstream calls, got %d", upMain.calls.Load())
	}

	// 5. Disabling cache (Size: 0) queries upstream every time.
	upDisabled := &countingUpstream{
		name: "udp://disabled:53",
		fn: func(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
			return makeAResp(m.Question[0].Name, 60, "10.0.0.3"), nil
		},
	}
	srvDisabled := &Server{
		cfg:       &Config{Default: "d", Cache: CacheConfig{Size: 0}},
		upstreams: map[string]Upstream{"d": upDisabled},
		cache:     newDNSCache(CacheConfig{Size: 0}),
	}
	for i := 0; i < 3; i++ {
		q := new(dns.Msg)
		q.SetQuestion("nocache.example.", dns.TypeA)
		srvDisabled.Resolve(context.Background(), q)
	}
	if upDisabled.calls.Load() != 3 {
		t.Fatalf("expected 3 upstream calls when cache disabled, got %d", upDisabled.calls.Load())
	}
}

func TestServerECSCacheIsolation(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	up := &countingUpstream{
		name: "https://ecs-upstream/dns-query",
		fn: func(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
			ip := "10.0.0.9"
			if s := subnetOf(m); s != nil {
				switch s.Address.String() {
				case "203.0.113.0":
					ip = "10.0.0.1"
				case "198.51.100.0":
					ip = "10.0.0.2"
				}
			}
			resp := makeAResp(m.Question[0].Name, 60, ip)
			if opt := m.IsEdns0(); opt != nil {
				resp.Extra = append(resp.Extra, dns.Copy(opt))
			}
			return resp, nil
		},
	}
	srv := &Server{
		cfg: &Config{
			Default: "up",
			ECS:     ECSConfig{Enabled: true, IPv4Prefix: 24, IPv6Prefix: 56},
			Cache:   CacheConfig{Size: 64},
		},
		upstreams: map[string]Upstream{"up": up},
		cache:     newDNSCache(CacheConfig{Size: 64}),
	}
	srv.cache.now = func() time.Time { return now }

	doReq := func(remote string, q *dns.Msg) (*dns.Msg, string) {
		t.Helper()
		wire, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/dns-query", bytes.NewReader(wire))
		r.Header.Set("Content-Type", "application/dns-message")
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("HTTP %d: %s", w.Code, w.Body.String())
		}
		resp := new(dns.Msg)
		if err := resp.Unpack(w.Body.Bytes()); err != nil {
			t.Fatal(err)
		}
		return resp, w.Header().Get("Cache-Control")
	}

	// 1. Client 203.0.113.7 (no EDNS) -> miss (calls=1), no OPT in reply, private cache-control.
	q1 := new(dns.Msg)
	q1.SetQuestion("geo.example.com.", dns.TypeA)
	r1, cc1 := doReq("203.0.113.7:1234", q1)
	if up.calls.Load() != 1 || r1.IsEdns0() != nil || cc1 != "private, max-age=60" {
		t.Fatalf("req1 unexpected: calls=%d opt=%v cc=%q", up.calls.Load(), r1.IsEdns0(), cc1)
	}
	if gotIP := r1.Answer[0].(*dns.A).A.String(); gotIP != "10.0.0.1" {
		t.Fatalf("req1 ip=%q want 10.0.0.1", gotIP)
	}

	// 2. Client 203.0.113.99 (same /24, with EDNS) -> hit (calls=1), keeps OPT without ECS, private.
	now = now.Add(10 * time.Second)
	q2 := new(dns.Msg)
	q2.SetQuestion("geo.example.com.", dns.TypeA)
	q2.SetEdns0(1232, false)
	r2, cc2 := doReq("203.0.113.99:4567", q2)
	if up.calls.Load() != 1 || r2.IsEdns0() == nil || subnetOf(r2) != nil || cc2 != "private, max-age=50" {
		t.Fatalf("req2 unexpected: calls=%d opt=%v subnet=%v cc=%q", up.calls.Load(), r2.IsEdns0(), subnetOf(r2), cc2)
	}

	// 3. Client 198.51.100.5 (different /24, no EDNS) -> miss (calls=2), gets 10.0.0.2.
	q3 := new(dns.Msg)
	q3.SetQuestion("geo.example.com.", dns.TypeA)
	r3, cc3 := doReq("198.51.100.5:1234", q3)
	if up.calls.Load() != 2 || cc3 != "private, max-age=60" {
		t.Fatalf("req3 unexpected: calls=%d cc=%q", up.calls.Load(), cc3)
	}
	if gotIP := r3.Answer[0].(*dns.A).A.String(); gotIP != "10.0.0.2" {
		t.Fatalf("req3 ip=%q want 10.0.0.2", gotIP)
	}

	// 4. Client 203.0.113.50 with explicit client-supplied ECS 203.0.113.0/24 -> hit (calls=2),
	//    preserves ECS option and Cache-Control has no "private,".
	q4 := new(dns.Msg)
	q4.SetQuestion("geo.example.com.", dns.TypeA)
	q4.SetEdns0(4096, false)
	q4.IsEdns0().Option = append(q4.IsEdns0().Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24,
		Address: netip.MustParseAddr("203.0.113.0").AsSlice(),
	})
	r4, cc4 := doReq("203.0.113.50:1234", q4)
	if up.calls.Load() != 2 || subnetOf(r4) == nil || strings.HasPrefix(cc4, "private") || cc4 != "max-age=50" {
		t.Fatalf("req4 unexpected: calls=%d subnet=%v cc=%q", up.calls.Load(), subnetOf(r4), cc4)
	}
}
