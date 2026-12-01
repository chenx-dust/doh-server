package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRuleMatch(t *testing.T) {
	cases := []struct {
		domain, remap, name string
		ok                  bool
		want                string
	}{
		{"example.com.", "", "example.com.", true, "example.com."},
		{"example.com.", "", "www.example.com.", false, ""},
		{"*.example.com.", "", "a.b.example.com.", true, "a.b.example.com."},
		{"*.example.com.", "", "example.com.", false, ""},
		{"*.example.com.", "", "badexample.com.", false, ""},
		{"old.net.", "new.org.", "old.net.", true, "new.org."},
		{"*.foo.test.", "*.example.com.", "a.b.foo.test.", true, "a.b.example.com."},
		{"*.bar.test.", "example.com.", "x.bar.test.", true, "example.com."},
		{"*", "", "anything.", true, "anything."},
		{"app*-old.example.net.", "app0-new.example.org.", "app0-old.example.net.", true, "app0-new.example.org."},
		{"node*-a.example.net.", "srv*-b.example.org.", "node0-a.example.net.", true, "srv0-b.example.org."},
		{"node*-a.example.net.", "srv*-b.example.org.", "node12-a.example.net.", true, "srv12-b.example.org."},
		{"node*-a.example.net.", "srv*-b.example.org.", "node0.evil-a.example.net.", false, ""},
		{"foo.*.example.com.", "bar.*.example.org.", "foo.a.b.example.com.", true, "bar.a.b.example.org."},
		{"foo.*.example.com.", "", "foo..example.com.", false, ""},
	}
	for _, c := range cases {
		r := Rule{Domain: c.domain, Remap: c.remap}
		ok, got := r.Match(c.name)
		if ok != c.ok || got != c.want {
			t.Errorf("%s/%s on %s: got (%v,%q) want (%v,%q)", c.domain, c.remap, c.name, ok, got, c.ok, c.want)
		}
	}
}

func TestLoadConfigCacheAndRules(t *testing.T) {
	writeTemp := func(t *testing.T, content string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Defaults when cache block is omitted.
	cfg, err := LoadConfig(writeTemp(t, "default: 1.1.1.1\n"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Cache.Size != 4096 || cfg.Cache.MinTTL != 0 || cfg.Cache.MaxTTL != 24*time.Hour {
		t.Fatalf("unexpected default cache config: %+v", cfg.Cache)
	}

	// Custom values.
	cfg, err = LoadConfig(writeTemp(t, `
default: 1.1.1.1
cache:
  size: 512
  min_ttl: 10s
  max_ttl: 1h
`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Cache.Size != 512 || cfg.Cache.MinTTL != 10*time.Second || cfg.Cache.MaxTTL != time.Hour {
		t.Fatalf("unexpected custom cache config: %+v", cfg.Cache)
	}

	// Disabling cache with size: 0.
	cfg, err = LoadConfig(writeTemp(t, `
default: 1.1.1.1
cache:
  size: 0
`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Cache.Size != 0 {
		t.Fatalf("expected cache size 0, got %d", cfg.Cache.Size)
	}

	// Valid single-* wildcard rule.
	cfg, err = LoadConfig(writeTemp(t, `
default: 1.1.1.1
rules:
  - domain: node*-a.example.net
    remap: srv*-b.example.org
`))
	if err != nil {
		t.Fatalf("unexpected error on wildcard rule: %v", err)
	}
	if ok, got := cfg.Rules[0].Match("node0-a.example.net."); !ok || got != "srv0-b.example.org." {
		t.Fatalf("unexpected rule match: ok=%v got=%q", ok, got)
	}

	// Invalid configs.
	invalid := []string{
		"default: 1.1.1.1\ncache:\n  size: -1\n",
		"default: 1.1.1.1\ncache:\n  min_ttl: -5s\n",
		"default: 1.1.1.1\ncache:\n  max_ttl: -5s\n",
		"default: 1.1.1.1\ncache:\n  min_ttl: 2m\n  max_ttl: 1m\n",
		"default: 1.1.1.1\nrules:\n  - domain: a*b*c.example.com\n",
		"default: 1.1.1.1\nrules:\n  - domain: a*.example.com\n    remap: b*c*.example.org\n",
		"default: 1.1.1.1\nrules:\n  - domain: example.com\n    remap: \"*.example.org\"\n",
		"default: 1.1.1.1\nrules:\n  - domain: \"*\"\n    remap: \"*.example.org\"\n",
	}
	for _, y := range invalid {
		if _, err := LoadConfig(writeTemp(t, y)); err == nil {
			t.Errorf("expected error for config:\n%s", y)
		}
	}
}
