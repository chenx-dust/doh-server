package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
	"gopkg.in/yaml.v3"
)

type CacheConfig struct {
	Size   int           `yaml:"size"`    // max cached entries; 0 disables caching
	MinTTL time.Duration `yaml:"min_ttl"` // optional lower bound for cached TTL
	MaxTTL time.Duration `yaml:"max_ttl"` // optional upper bound for cached TTL
}

type Config struct {
	Listen  string `yaml:"listen"`   // e.g. ":8053"
	Path    string `yaml:"path"`     // e.g. "/dns-query"
	TLSCert string `yaml:"tls_cert"` // optional; serve HTTPS when both are set
	TLSKey  string `yaml:"tls_key"`

	Timeout time.Duration `yaml:"timeout"` // per upstream query
	Cache   CacheConfig   `yaml:"cache"`

	// Named upstreams. Value forms:
	//   https://host/dns-query  (DoH)
	//   tls://host:853          (DNS over TLS)
	//   udp://host:53, tcp://host:53, or bare host[:port] (plain DNS, UDP)
	Upstreams map[string]string `yaml:"upstreams"`

	// Upstream used when no rule matches (name from Upstreams, or a literal address).
	Default string `yaml:"default"`

	Rules []Rule `yaml:"rules"`

	ECS ECSConfig `yaml:"ecs"`
}

type Rule struct {
	// "example.com" matches exactly; "*.example.com" matches any subdomain
	// (any depth) but not example.com itself; a single "*" inside a label
	// (e.g. "foo*-bar.example.com") matches within that label; "*" matches everything.
	Domain string `yaml:"domain"`
	// Optional. Query this domain instead. If both Domain and Remap contain
	// "*", the substring matched by Domain's "*" replaces Remap's "*".
	Remap string `yaml:"remap"`
	// Optional. Upstream name or literal address; falls back to Default.
	Upstream string `yaml:"upstream"`
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		Listen:  ":8053",
		Path:    "/dns-query",
		Timeout: 5 * time.Second,
		Cache: CacheConfig{
			Size:   4096,
			MaxTTL: 24 * time.Hour,
		},
		ECS: ECSConfig{IPv4Prefix: 24, IPv6Prefix: 56},
	}
	if err := yaml.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.Cache.Size < 0 {
		return nil, fmt.Errorf("config: cache.size must be >= 0")
	}
	if cfg.Cache.MinTTL < 0 {
		return nil, fmt.Errorf("config: cache.min_ttl must be >= 0")
	}
	if cfg.Cache.MaxTTL < 0 {
		return nil, fmt.Errorf("config: cache.max_ttl must be >= 0")
	}
	if cfg.Cache.MaxTTL > 0 && cfg.Cache.MinTTL > cfg.Cache.MaxTTL {
		return nil, fmt.Errorf("config: cache.min_ttl exceeds cache.max_ttl")
	}
	if cfg.Default == "" {
		return nil, fmt.Errorf("config: 'default' upstream is required")
	}
	if err := cfg.ECS.validate(); err != nil {
		return nil, fmt.Errorf("config: ecs: %w", err)
	}
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		if r.Domain == "" {
			return nil, fmt.Errorf("config: rule %d has empty domain", i)
		}
		r.Domain = normalize(r.Domain)
		if strings.Count(r.Domain, "*") > 1 {
			return nil, fmt.Errorf("config: rule %q: at most one '*' is supported", r.Domain)
		}
		if r.Remap != "" {
			r.Remap = normalize(r.Remap)
			if strings.Count(r.Remap, "*") > 1 {
				return nil, fmt.Errorf("config: rule %q: at most one '*' is supported in remap", r.Domain)
			}
			if strings.Contains(r.Remap, "*") && (r.Domain == "*" || !strings.Contains(r.Domain, "*")) {
				return nil, fmt.Errorf("config: rule %q: wildcard remap requires wildcard domain", r.Domain)
			}
		}
	}
	return cfg, nil
}

// normalize lowercases and makes a name fully qualified ("example.com.").
func normalize(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "*" {
		return s
	}
	return dns.Fqdn(s)
}

// Match reports whether name (lowercase FQDN) matches the rule, and returns
// the name that should actually be queried.
func (r *Rule) Match(name string) (bool, string) {
	if r.Domain == "*" {
		if r.Remap != "" {
			return true, r.Remap
		}
		return true, name
	}
	prefix, suffix, hasStar := strings.Cut(r.Domain, "*")
	if !hasStar {
		if name != r.Domain {
			return false, ""
		}
		if r.Remap == "" {
			return true, name
		}
		return true, r.Remap
	}
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, suffix) || len(name) < len(prefix)+len(suffix) {
		return false, ""
	}
	captured := name[len(prefix) : len(name)-len(suffix)]
	standalone := (prefix == "" || strings.HasSuffix(prefix, ".")) && strings.HasPrefix(suffix, ".")
	if standalone {
		if len(captured) == 0 {
			return false, ""
		}
	} else if strings.ContainsRune(captured, '.') {
		return false, ""
	}
	if r.Remap == "" {
		return true, name
	}
	if rp, rs, ok := strings.Cut(r.Remap, "*"); ok {
		return true, rp + captured + rs
	}
	return true, r.Remap
}
