package main

import (
	"container/list"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type cacheKey struct {
	upstream string
	name     string
	qtype    uint16
	qclass   uint16
	cd       bool
	do       bool
	ecs      string
}

type cacheEntry struct {
	key       cacheKey
	msg       *dns.Msg
	storedAt  time.Time
	expiresAt time.Time
}

type dnsCache struct {
	mu         sync.Mutex
	maxEntries int
	minTTL     time.Duration
	maxTTL     time.Duration
	lru        *list.List
	entries    map[cacheKey]*list.Element
	now        func() time.Time
}

// newDNSCache constructs a thread-safe TTL-aware LRU DNS cache.
// Returns nil when cfg.Size <= 0.
func newDNSCache(cfg CacheConfig) *dnsCache {
	if cfg.Size <= 0 {
		return nil
	}
	return &dnsCache{
		maxEntries: cfg.Size,
		minTTL:     cfg.MinTTL,
		maxTTL:     cfg.MaxTTL,
		lru:        list.New(),
		entries:    make(map[cacheKey]*list.Element),
		now:        time.Now,
	}
}

func (c *dnsCache) Get(key cacheKey) (*dns.Msg, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	entry := elem.Value.(*cacheEntry)
	now := c.now()
	if !now.Before(entry.expiresAt) {
		c.lru.Remove(elem)
		delete(c.entries, key)
		return nil, false
	}

	c.lru.MoveToFront(elem)
	msg := entry.msg.Copy()
	elapsed := uint32(now.Sub(entry.storedAt) / time.Second)
	remaining := uint32(entry.expiresAt.Sub(now) / time.Second)
	adjustTTL(msg, elapsed, remaining)
	return msg, true
}

func (c *dnsCache) Set(key cacheKey, resp *dns.Msg) {
	ttl := cacheTTL(resp)
	if ttl <= 0 {
		return
	}
	if c.minTTL > 0 && ttl < c.minTTL {
		ttl = c.minTTL
	}
	if c.maxTTL > 0 && ttl > c.maxTTL {
		ttl = c.maxTTL
	}

	stored := resp.Copy()

	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	entry := &cacheEntry{
		key:       key,
		msg:       stored,
		storedAt:  now,
		expiresAt: now.Add(ttl),
	}

	if elem, ok := c.entries[key]; ok {
		elem.Value = entry
		c.lru.MoveToFront(elem)
		return
	}

	if c.lru.Len() >= c.maxEntries {
		if back := c.lru.Back(); back != nil {
			c.lru.Remove(back)
			delete(c.entries, back.Value.(*cacheEntry).key)
		}
	}
	c.entries[key] = c.lru.PushFront(entry)
}

func adjustTTL(m *dns.Msg, elapsed, remaining uint32) {
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			hdr := rr.Header()
			if hdr.Rrtype == dns.TypeOPT {
				continue
			}
			if hdr.Ttl > elapsed {
				hdr.Ttl -= elapsed
			} else {
				hdr.Ttl = remaining
			}
		}
	}
}

func cacheTTL(m *dns.Msg) time.Duration {
	if m == nil || m.Truncated {
		return 0
	}
	switch m.Rcode {
	case dns.RcodeSuccess:
		if len(m.Answer) > 0 {
			var min uint32
			found := false
			for _, sec := range [][]dns.RR{m.Answer, m.Ns} {
				for _, rr := range sec {
					hdr := rr.Header()
					if hdr.Rrtype == dns.TypeOPT {
						continue
					}
					if !found || hdr.Ttl < min {
						min = hdr.Ttl
						found = true
					}
				}
			}
			if found && min > 0 {
				return time.Duration(min) * time.Second
			}
			return 0
		}
		return negativeTTL(m.Ns)
	case dns.RcodeNameError:
		return negativeTTL(m.Ns)
	default:
		return 0
	}
}

func negativeTTL(ns []dns.RR) time.Duration {
	for _, rr := range ns {
		if soa, ok := rr.(*dns.SOA); ok {
			ttl := min(soa.Hdr.Ttl, soa.Minttl)
			if ttl == 0 {
				return 0
			}
			return time.Duration(ttl) * time.Second
		}
	}
	return 0
}

func ecsCacheKey(opt *dns.OPT) string {
	if opt == nil {
		return ""
	}
	for _, o := range opt.Option {
		if s, ok := o.(*dns.EDNS0_SUBNET); ok {
			if addr, ok := netip.AddrFromSlice(s.Address); ok {
				addr = addr.Unmap()
				bits := int(s.SourceNetmask)
				if bits < 0 {
					bits = 0
				} else if bits > addr.BitLen() {
					bits = addr.BitLen()
				}
				return netip.PrefixFrom(addr, bits).Masked().String()
			}
			return fmt.Sprintf("%d:%x/%d", s.Family, s.Address, s.SourceNetmask)
		}
	}
	return ""
}
